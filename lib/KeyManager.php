<?php

declare(strict_types=1);
/**
 * @author Björn Schießle <bjoern@schiessle.org>
 * @author Clark Tomlinson <fallen013@gmail.com>
 * @author Lukas Reschke <lukas@statuscode.ch>
 * @author Thomas Müller <thomas.mueller@tmit.eu>
 * @author Vincent Petry <pvince81@owncloud.com>
 *
 * @copyright Copyright (c) 2019, ownCloud GmbH
 * Modified by BW-Tech GmbH for owncloud.online (PHP 8.4).
 *
 * @license AGPL-3.0
 *
 * This code is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License, version 3,
 * as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License, version 3,
 * along with this program.  If not, see <http://www.gnu.org/licenses/>
 *
 */
namespace OCA\Encryption;

use OC\Encryption\Exceptions\DecryptionFailedException;
use OC\Files\View;
use OC\HintException;
use OCA\Encryption\Crypto\Encryption;
use OCA\Encryption\Exceptions\PrivateKeyMissingException;
use OCA\Encryption\Exceptions\PublicKeyMissingException;
use OCA\Encryption\Crypto\Crypt;
use OCP\Encryption\Keys\IStorage;
use OCP\IConfig;
use OCP\ILogger;
use OCP\IUserSession;
use OCP\Lock\LockedException;

class KeyManager {
	/** @var array<string, string> geöffnete Hauptschlüssel nach Kennung, denn eine Anfrage liest oft viele Dateien */
	private array $masterPrivateKeys = [];
	private string $recoveryKeyId;
	private string $publicShareKeyId;
	private string $masterKeyId;
	/** @var string|false UserID */
	private $keyId;
	private string $publicKeyId = 'publicKey';
	private string $privateKeyId = 'privateKey';
	private string $shareKeyId = 'shareKey';
	private string $fileKeyId = 'fileKey';

	public function __construct(
		private readonly IStorage $keyStorage,
		private readonly Crypt $crypt,
		private readonly IConfig $config,
		?IUserSession $userSession,
		protected readonly Session $session,
		private readonly ILogger $log,
		private readonly Util $util,
		private readonly KeyPairGuard $keyPairGuard
	) {
		// App-Werte als Zeichenkette lesen: appconfig.configvalue darf NULL sein
		// (etwa in übernommenen Datenbanken), die Eigenschaften sind string.
		$this->recoveryKeyId = (string)$this->config->getAppValue(
			'encryption',
			'recoveryKeyId'
		);
		if (empty($this->recoveryKeyId)) {
			$this->recoveryKeyId = 'recoveryKey_' . \substr(\md5((string)\time()), 0, 8);
			$this->config->setAppValue(
				'encryption',
				'recoveryKeyId',
				$this->recoveryKeyId
			);
		}

		$this->setPublicShareKeyIDAndMasterKeyId();

		$this->keyId = $userSession !== null && $userSession->isLoggedIn() ? $userSession->getUser()->getUID() : false;
	}

	/**
	 * check if key pair for public link shares exists, if not we create one
	 */
	public function validateShareKey(): void {
		$this->ensureSystemKeyPair(
			$this->publicShareKeyId,
			fn (): string => $this->getPublicShareKey(),
			// Encrypt private key empty passphrase
			fn (string $privateKey) => $this->crypt->encryptPrivateKey($privateKey, '')
		);
	}

	/**
	 * check if a key pair for the master key exists, if not we create one
	 */
	public function validateMasterKey(): void {
		if ($this->util->isMasterKeyEnabled() === false) {
			return;
		}

		$this->ensureSystemKeyPair(
			$this->masterKeyId,
			fn (): string => $this->getPublicMasterKey(),
			// Encrypt private key with system password
			fn (string $privateKey) => $this->crypt->encryptPrivateKey($privateKey, $this->getMasterKeyPassword(), $this->masterKeyId)
		);
	}

	/**
	 * Schlüsselpaar des Systems anlegen, wenn es noch keins gibt.
	 *
	 * Fehlt eines, das es schon gab, entsteht kein neues: Es käme an die Stelle des alten, und keine der damit
	 * verschlüsselten Dateien ließe sich je wieder öffnen – dabei war vielleicht nur der Speicher kurz weg.
	 *
	 * @param callable(): string $getPublicKey
	 * @param callable(string): (string|false) $encryptPrivateKey
	 */
	private function ensureSystemKeyPair(string $keyId, callable $getPublicKey, callable $encryptPrivateKey): void {
		if (!empty($getPublicKey())) {
			$this->keyPairGuard->markAsCreated($keyId);
			return;
		}
		if ($this->keyPairGuard->isMarkedAsCreated($keyId)) {
			$this->logMissingKeyPair($keyId);
			return;
		}
		try {
			$this->keyPairGuard->runExclusively($keyId, function () use ($keyId, $getPublicKey, $encryptPrivateKey): void {
				if (!empty($getPublicKey())) {
					return;
				}
				if ($this->keyPairGuard->wasCreatedMeanwhile($keyId)) {
					$this->logMissingKeyPair($keyId);
					return;
				}
				$keyPair = $this->crypt->createKeyPair();
				$encryptedKey = \is_array($keyPair) ? $encryptPrivateKey($keyPair['privateKey']) : false;
				// Der öffentliche Schlüssel kommt zuletzt, an ihm erkennen alle anderen das fertige Paar. Stünde er
				// allein da, etwa nach einer vollen Platte, ließe sich nichts öffnen, was damit verschlüsselt wird.
				if ($encryptedKey === false
					|| !$this->setSystemPrivateKey($keyId, $this->crypt->generateHeader() . $encryptedKey)
					|| !$this->keyStorage->setSystemUserKey($keyId . '.publicKey', $keyPair['publicKey'], Encryption::ID)) {
					$this->log->error('Could not create the encryption key pair "{keyId}".', ['app' => 'encryption', 'keyId' => $keyId]);
					return;
				}
				$this->keyPairGuard->markAsCreated($keyId);
			});
		} catch (LockedException $e) {
			$this->log->warning(
				'Another request has not finished creating the encryption key pair "{keyId}" yet.',
				['app' => 'encryption', 'keyId' => $keyId]
			);
		}
	}

	private function logMissingKeyPair(string $keyId): void {
		$this->log->error(
			'The encryption key pair "{keyId}" was created earlier but cannot be found. No new one is created, because it could not open the existing files. '
			. 'If this message persists, restore the folder files_encryption from your backup.',
			['app' => 'encryption', 'keyId' => $keyId]
		);
	}

	public function recoveryKeyExists(): bool {
		$key = $this->getRecoveryKey();
		return (!empty($key));
	}

	/**
	 * get recovery key
	 */
	public function getRecoveryKey(): string {
		return $this->keyStorage->getSystemUserKey($this->recoveryKeyId . '.publicKey', Encryption::ID);
	}

	/**
	 * get recovery key ID
	 */
	public function getRecoveryKeyId(): string {
		return $this->recoveryKeyId;
	}

	public function checkRecoveryPassword(string $password): bool {
		$recoveryKey = $this->keyStorage->getSystemUserKey($this->recoveryKeyId . '.privateKey', Encryption::ID);
		try {
			$decryptedRecoveryKey = $this->crypt->decryptPrivateKey($recoveryKey, $password);
		} catch (HintException $e) {
			// Falsches oder leeres Kennwort: die Signaturprüfung des Schlüssels scheitert mit „Bad Signature“
			return false;
		}

		if ($decryptedRecoveryKey) {
			return true;
		}
		return false;
	}

	public function storeKeyPair(string $uid, string $password, array $keyPair): bool {
		// Nie einen privaten Nutzerschlüssel mit leerem Kennwort ablegen: Er wäre
		// faktisch ungeschützt (siehe Users\Setup::setupUser()).
		if ($uid === '' || $password === '') {
			return false;
		}
		$encryptedKey = $this->crypt->encryptPrivateKey($keyPair['privateKey'], $password, $uid);
		if (!$encryptedKey || !$this->setPrivateKey($uid, $this->crypt->generateHeader() . $encryptedKey)) {
			return false;
		}

		// Save Public Key
		if (!$this->setPublicKey($uid, $keyPair['publicKey'])) {
			// Mit einem halben Paar käme das Konto nicht mehr an seine Dateien, ohne entsteht es bei der nächsten Anmeldung
			$this->deletePrivateKey($uid);
			return false;
		}
		return true;
	}

	public function setRecoveryKey(string $password, array $keyPair): bool {
		// Save Public Key
		$this->keyStorage->setSystemUserKey(
			$this->getRecoveryKeyId() .
			'.publicKey',
			$keyPair['publicKey'],
			Encryption::ID
		);

		$encryptedKey = $this->crypt->encryptPrivateKey($keyPair['privateKey'], $password);
		$header = $this->crypt->generateHeader();

		if ($encryptedKey) {
			$this->setSystemPrivateKey($this->getRecoveryKeyId(), $header . $encryptedKey);
			return true;
		}
		return false;
	}

	public function setPublicKey(string $userId, string $key): bool {
		return $this->keyStorage->setUserKey($userId, $this->publicKeyId, $key, Encryption::ID);
	}

	public function setPrivateKey(string $userId, string $key): bool {
		return $this->keyStorage->setUserKey(
			$userId,
			$this->privateKeyId,
			$key,
			Encryption::ID
		);
	}

	/**
	 * write file key to key storage
	 */
	public function setFileKey(string $path, string $key): bool {
		return $this->keyStorage->setFileKey($path, $this->fileKeyId, $key, Encryption::ID);
	}

	/**
	 * set all file keys (the file key and the corresponding share keys)
	 */
	public function setAllFileKeys(string $path, array $keys): void {
		$this->setFileKey($path, $keys['data']);
		foreach ($keys['keys'] as $uid => $keyFile) {
			$this->setShareKey($path, (string)$uid, $keyFile);
		}
	}

	/**
	 * Alle Schlüssel einer vorhandenen Datei austauschen. Die alten bleiben, bis die neuen vollständig gespeichert sind:
	 * Vorher gelöscht, wäre die Datei verloren, wenn die Platte gerade voll ist.
	 */
	public function replaceAllFileKeys(string $path, array $keys): void {
		// Lange Dateinamen gekürzt, mehr als 255 Zeichen nimmt kein Dateisystem
		$name = \mb_strcut(\substr($path, (int)\strrpos($path, '/') + 1), 0, 200, 'UTF-8');
		$previous = \dirname($path) . '/' . $name . '.keys' . \random_int(0, \mt_getrandmax()) . '.old';
		if (!$this->keyStorage->renameKeys($path, $previous)) {
			throw new \RuntimeException('Could not replace the encryption keys of the file');
		}
		try {
			$this->setAllFileKeys($path, $keys);
			if ($this->getEncryptedFileKey($path) !== $keys['data']) {
				throw new \RuntimeException('Could not store the encryption keys of the file');
			}
			foreach ($keys['keys'] as $uid => $keyFile) {
				if ($this->getShareKey($path, (string)$uid) !== $keyFile) {
					throw new \RuntimeException('Could not store the encryption keys of the file');
				}
			}
		} catch (\Throwable $e) {
			$this->deleteAllFileKeys($path);
			$this->keyStorage->renameKeys($previous, $path);
			throw $e;
		}
		$this->deleteAllFileKeys($previous);
	}

	/**
	 * write share key to the key storage
	 */
	public function setShareKey(string $path, string $uid, string $key): bool {
		$keyId = $uid . '.' . $this->shareKeyId;
		return $this->keyStorage->setFileKey($path, $keyId, $key, Encryption::ID);
	}

	/**
	 * Decrypt private key and store it
	 *
	 * Anmeldungen ohne Kennwort reichen null (OAuth2) oder '' (OpenID Connect,
	 * Apache, Token ohne Kennwort) durch; beides wird gleich behandelt.
	 * - Master-Key: Die Passphrase kommt aus dem Master-Key, die Anmeldung ist
	 *   egal (wie upstream).
	 * - Nutzerschlüssel: Versucht wird das leere Kennwort. Das öffnet nur
	 *   Schlüssel, die schon mit leerem Kennwort abgelegt wurden (Bestand von
	 *   10.x mit Apache-/SSO-Anmeldung), sonst sauber false mit Warnung - der
	 *   private Schlüssel bleibt für diese Sitzung zu.
	 *
	 * @param string|null $uid user id
	 * @param string|null $passPhrase users password, null/'' bei Anmeldung ohne Kennwort
	 */
	public function init(?string $uid, ?string $passPhrase): bool {
		$this->session->setStatus(Session::INIT_EXECUTED);

		$uid = $uid ?? '';
		$passPhrase = $passPhrase ?? '';
		$passwordlessUserKeyLogin = false;
		try {
			if ($this->util->isMasterKeyEnabled()) {
				$uid = $this->getMasterKeyId();
				$passPhrase = $this->getMasterKeyPassword();
				$privateKey = $this->getSystemPrivateKey($uid);
			} else {
				if ($uid === '') {
					return false;
				}
				$passwordlessUserKeyLogin = ($passPhrase === '');
				$privateKey = $this->getPrivateKey($uid);
			}
			$privateKey = $this->crypt->decryptPrivateKey($privateKey, $passPhrase, $uid);
		} catch (PrivateKeyMissingException $e) {
			return false;
		} catch (DecryptionFailedException $e) {
			if ($passwordlessUserKeyLogin) {
				$this->logPasswordlessLogin($uid);
			}
			return false;
		} catch (\Exception $e) {
			if ($passwordlessUserKeyLogin) {
				$this->logPasswordlessLogin($uid);
			} else {
				$this->log->warning(
					'Could not decrypt the private key from user "' . $uid . '"" during login. ' .
					'Assume password change on the user back-end. Error message: '
					. $e->getMessage()
				);
			}
			return false;
		}

		if ($privateKey) {
			$this->session->setPrivateKey($privateKey);
			$this->session->setStatus(Session::INIT_SUCCESSFUL);
			return true;
		}

		if ($passwordlessUserKeyLogin) {
			$this->logPasswordlessLogin($uid);
		}
		return false;
	}

	/**
	 * Warnung für eine Anmeldung ohne Kennwort im Nutzerschlüssel-Modus
	 */
	private function logPasswordlessLogin(string $uid): void {
		$this->log->warning(
			'User "{uid}" logged in without a password (e.g. OAuth2, OpenID Connect or a token without password). '
			. 'In user-key mode the private key is protected by the login password and stays locked for this session; '
			. 'encrypted files cannot be read. Use master key encryption for instances with such logins.',
			['app' => 'encryption', 'uid' => $uid]
		);
	}

	/**
	 * @throws PrivateKeyMissingException
	 */
	public function getPrivateKey(string $userId): string {
		$privateKey = $this->keyStorage->getUserKey(
			$userId,
			$this->privateKeyId,
			Encryption::ID
		);

		if (\strlen($privateKey) !== 0) {
			return $privateKey;
		}
		throw new PrivateKeyMissingException($userId);
	}

	/**
	 * Dateischlüssel entschlüsseln.
	 *
	 * @param string|null $uid null oder '' = öffentlicher Zugriff ohne Nutzer
	 *                         (öffentlicher Link, Kommandozeile, Cron); der Kern
	 *                         reicht dann null durch (EncryptionWrapper).
	 */
	public function getFileKey(string $path, ?string $uid): string {
		if ($uid === '') {
			$uid = null;
		}
		$publicAccess = ($uid === null);
		$encryptedFileKey = $this->keyStorage->getFileKey($path, $this->fileKeyId, Encryption::ID);

		if (empty($encryptedFileKey)) {
			return '';
		}

		if ($this->util->isMasterKeyEnabled()) {
			$uid = $this->getMasterKeyId();
			$shareKey = $this->getShareKey($path, $uid);
			if ($publicAccess || !$this->session->isPrivateKeySet()) {
				// Auch Sitzungen von vor dem Einschalten, Hintergrundaufgaben und occ kennen den Hauptschlüssel nicht
				$privateKey = $this->getMasterPrivateKey();
			} else {
				// when logged in, the master key is already decrypted in the session
				$privateKey = $this->session->getPrivateKey();
			}
		} elseif ($publicAccess) {
			// use public share key for public links
			$uid = $this->getPublicShareKeyId();
			$shareKey = $this->getShareKey($path, $uid);
			$privateKey = $this->keyStorage->getSystemUserKey($this->publicShareKeyId . '.privateKey', Encryption::ID);
			$privateKey = $this->crypt->decryptPrivateKey($privateKey);
		} else {
			$shareKey = $this->getShareKey($path, $uid);
			$privateKey = $this->session->getPrivateKey();
		}

		if ($shareKey && $privateKey) {
			return $this->crypt->multiKeyDecrypt(
				$encryptedFileKey,
				$shareKey,
				$privateKey
			);
		}

		return '';
	}

	/**
	 * Privater Hauptschlüssel, mit dem Kennwort aus der config.php geöffnet
	 *
	 * @return string|false
	 */
	private function getMasterPrivateKey(): string|false {
		$masterKeyId = $this->getMasterKeyId();
		if (!isset($this->masterPrivateKeys[$masterKeyId])) {
			$privateKey = $this->crypt->decryptPrivateKey($this->getSystemPrivateKey($masterKeyId), $this->getMasterKeyPassword(), $masterKeyId);
			if (!$privateKey) {
				return false;
			}
			$this->masterPrivateKeys[$masterKeyId] = $privateKey;
		}
		return $this->masterPrivateKeys[$masterKeyId];
	}

	/**
	 * Get the current version of a file
	 */
	public function getVersion(string $path, View $view): int {
		$fileInfo = $view->getFileInfo($path);
		if ($fileInfo === false) {
			return 0;
		}
		return $fileInfo->getEncryptedVersion();
	}

	/**
	 * Set the current version of a file
	 */
	public function setVersion(string $path, int $version, View $view): void {
		$fileInfo = $view->getFileInfo($path);

		if ($fileInfo !== false) {
			$cache = $fileInfo->getStorage()->getCache();
			$cache->update($fileInfo->getId(), ['encrypted' => $version, 'encryptedVersion' => $version]);
		}
	}

	/**
	 * get the encrypted file key
	 */
	public function getEncryptedFileKey(string $path): string {
		$encryptedFileKey = $this->keyStorage->getFileKey(
			$path,
			$this->fileKeyId,
			Encryption::ID
		);

		return $encryptedFileKey;
	}

	/**
	 * delete share key
	 */
	public function deleteShareKey(string $path, string $keyId): bool {
		return $this->keyStorage->deleteFileKey(
			$path,
			$keyId . '.' . $this->shareKeyId,
			Encryption::ID
		);
	}

	/**
	 * @return mixed
	 */
	public function getShareKey(string $path, string $uid) {
		$keyId = $uid . '.' . $this->shareKeyId;
		return $this->keyStorage->getFileKey($path, $keyId, Encryption::ID);
	}

	/**
	 * check if user has a private and a public key
	 *
	 * @throws PrivateKeyMissingException
	 * @throws PublicKeyMissingException
	 */
	public function userHasKeys(string $userId): bool {
		$privateKey = $publicKey = true;
		$exception = null;

		try {
			$this->getPrivateKey($userId);
		} catch (PrivateKeyMissingException $e) {
			$privateKey = false;
			$exception = $e;
		}
		try {
			$this->getPublicKey($userId);
		} catch (PublicKeyMissingException $e) {
			$publicKey = false;
			$exception = $e;
		}

		if ($privateKey && $publicKey) {
			return true;
		} elseif (!$privateKey && !$publicKey) {
			return false;
		} else {
			throw $exception;
		}
	}

	/**
	 * @return mixed
	 * @throws PublicKeyMissingException
	 */
	public function getPublicKey(string $userId) {
		$publicKey = $this->keyStorage->getUserKey($userId, $this->publicKeyId, Encryption::ID);

		if (\strlen($publicKey) !== 0) {
			return $publicKey;
		}
		throw new PublicKeyMissingException($userId);
	}

	/**
	 * Wie bei getMasterKeyId(): Nach dem Neuanlegen der Schlüssel gilt eine andere Kennung als beim Start des Prozesses
	 */
	public function getPublicShareKeyId(): string {
		$this->publicShareKeyId = (string)$this->config->getAppValue('encryption', 'publicShareKeyId');
		return $this->publicShareKeyId;
	}

	/**
	 * get public key for public link shares
	 */
	public function getPublicShareKey(): string {
		return $this->keyStorage->getSystemUserKey($this->getPublicShareKeyId() . '.publicKey', Encryption::ID);
	}

	public function backupAllKeys(string $purpose, bool $timestamp = true, bool $includeUserKeys = true): void {
		//		$backupDir = $this->keyStorage->;
	}

	/**
	 * creat a backup of the users private and public key and then  delete it
	 */
	public function deleteUserKeys(string $uid): void {
		$this->backupAllKeys('password_reset');
		$this->deletePublicKey($uid);
		$this->deletePrivateKey($uid);
	}

	public function deletePublicKey(string $uid): bool {
		return $this->keyStorage->deleteUserKey($uid, $this->publicKeyId, Encryption::ID);
	}

	private function deletePrivateKey(string $uid): bool {
		return $this->keyStorage->deleteUserKey($uid, $this->privateKeyId, Encryption::ID);
	}

	public function deleteAllFileKeys(string $path): bool {
		return $this->keyStorage->deleteAllFileKeys($path);
	}

	/**
	 * @throws PublicKeyMissingException
	 */
	public function getPublicKeys(array $userIds): array {
		$keys = [];

		foreach ($userIds as $userId) {
			try {
				$keys[$userId] = $this->getPublicKey($userId);
			} catch (PublicKeyMissingException $e) {
				continue;
			}
		}

		return $keys;
	}

	/**
	 * @return string returns openssl key
	 */
	public function getSystemPrivateKey(string $keyId): string {
		return $this->keyStorage->getSystemUserKey($keyId . '.' . $this->privateKeyId, Encryption::ID);
	}

	/**
	 * @return string returns openssl key
	 */
	public function setSystemPrivateKey(string $keyId, string $key) {
		return $this->keyStorage->setSystemUserKey(
			$keyId . '.' . $this->privateKeyId,
			$key,
			Encryption::ID
		);
	}

	/**
	 * add system keys such as the public share key and the recovery key
	 *
	 * @throws PublicKeyMissingException
	 */
	public function addSystemKeys(array $accessList, array $publicKeys, ?string $uid): array {
		if (!empty($accessList['public'])) {
			$publicShareKey = $this->getPublicShareKey();
			if (empty($publicShareKey)) {
				throw new PublicKeyMissingException($this->getPublicShareKeyId());
			}
			$publicKeys[$this->getPublicShareKeyId()] = $publicShareKey;
		}

		// Ohne Nutzer (öffentlicher Link, Kommandozeile) gibt es keine
		// Wiederherstellungs-Einstellung eines Nutzers; upstream fragte mit null
		// und bekam dieselbe Antwort ("nicht eingeschaltet").
		if ($uid !== null && $uid !== '' &&
			$this->recoveryKeyExists() &&
			$this->util->isRecoveryEnabledForUser($uid)) {
			$publicKeys[$this->getRecoveryKeyId()] = $this->getRecoveryKey();
		}

		return $publicKeys;
	}

	/**
	 * get master key password
	 *
	 * @throws \Exception
	 */
	public function getMasterKeyPassword(): string {
		$password = $this->config->getSystemValue('secret');
		if (empty($password)) {
			throw new \Exception('Can not get secret from ownCloud instance');
		}

		return $password;
	}

	/**
	 * return master key id
	 */
	public function getMasterKeyId(): string {
		$masterKeyId = (string)$this->config->getAppValue('encryption', 'masterKeyId');
		if ($masterKeyId !== $this->masterKeyId) {
			$this->masterKeyId = $masterKeyId;
		}
		return $this->masterKeyId;
	}

	/**
	 * get public master key
	 */
	public function getPublicMasterKey(): string {
		return $this->keyStorage->getSystemUserKey($this->getMasterKeyId() . '.publicKey', Encryption::ID);
	}

	/**
	 * set publicShareKeyId and masterKeyId if not set
	 */
	public function setPublicShareKeyIDAndMasterKeyId(): void {
		$this->publicShareKeyId = (string)$this->config->getAppValue(
			'encryption',
			'publicShareKeyId'
		);
		if ($this->publicShareKeyId === '') {
			$this->publicShareKeyId = 'pubShare_' . \substr(\md5((string)\time()), 0, 8);
			$this->config->setAppValue('encryption', 'publicShareKeyId', $this->publicShareKeyId);
		}

		$this->masterKeyId = (string)$this->config->getAppValue(
			'encryption',
			'masterKeyId'
		);
		if ($this->masterKeyId === '') {
			$this->masterKeyId = 'master_' . \substr(\md5((string)\time()), 0, 8);
			$this->config->setAppValue('encryption', 'masterKeyId', $this->masterKeyId);
		}
	}
}
