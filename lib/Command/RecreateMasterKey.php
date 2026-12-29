<?php

declare(strict_types=1);
/**
* @author Sujith Haridasan <sharidasan@owncloud.com>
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

namespace OCA\Encryption\Command;

use OC\Files\Cache\Storage;
use OC\Files\Filesystem;
use OC\Files\Storage\Wrapper\Encryption as EncryptionWrapper;
use OC\Files\Storage\Wrapper\Wrapper;
use OC\Files\View;
use OCA\Encryption\Factory\EncDecAllFactory;
use OCA\Encryption\Util;
use OCP\App\IAppManager;
use OCP\Files\Storage as IStorage;
use OCP\IAppConfig;
use OCP\IDBConnection;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Helper\ProgressBar;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\ConfirmationQuestion;

class RecreateMasterKey extends Command {
	/** So viele Dateien nennt der Befehl höchstens, wenn sie sich nicht entschlüsseln ließen */
	private const MAX_REPORTED_FILES = 50;

	/** So groß ist ein Block einer verschlüsselten Datei */
	private const BLOCK_SIZE = 8192;

	/** @var array<int, IStorage|null> Speicher ohne Entschlüsselung, nach ihrer Nummer im Dateicache */
	private array $rawStorages = [];

	/** @var array<int, string> Speicher mit verschlüsselten Dateien, die in keinem Konto mehr eingehängt sind, nach ihrer Nummer */
	private array $unmountedStorages = [];

	public function __construct(
		protected readonly View $rootView,
		protected readonly Util $util,
		protected readonly \OC\Encryption\Util $encUtil,
		protected readonly IAppManager $appManager,
		protected readonly IAppConfig $appConfig,
		private readonly EncDecAllFactory $encDecAllFactory,
		private readonly IDBConnection $connection
	) {
		parent::__construct();
	}

	#[\Override]
	protected function configure(): void {
		parent::configure();

		$this
			->setName('encryption:recreate-master-key')
			->setDescription('Replace existing master key with new one. Encrypt the file system with newly created master key')
		;

		$this->addOption(
			'yes',
			'y',
			InputOption::VALUE_NONE,
			'Answer yes to all questions'
		);
	}

	/**
	 * @throws \Exception
	 */
	#[\Override]
	protected function execute(InputInterface $input, OutputInterface $output): int {
		$yes = $input->getOption('yes');
		if ($this->util->isMasterKeyEnabled()) {
			$question = new ConfirmationQuestion(
				'Warning: In order to re-create master key, the entire ownCloud filesystem will be decrypted and then encrypted using new master key.'
				. ' Do you want to continue? (y/n)',
				false
			);
			//$questionHelper = $this->getHelper('question');
			if ($yes || $this->getHelper('question')->ask($input, $output, $question)) {
				$output->writeln("Decryption started\n");
				$progress = new ProgressBar($output);
				$progress->start();
				$progress->setMessage("Decryption in progress...");
				$progress->advance();

				//Get DecryptAll object from the factory
				$decryptAll = $this->encDecAllFactory->getDecryptAllObj();
				$decryptAll->decryptAll($input, $output);

				$progress->finish();

				// Was jetzt noch verschlüsselt ist, ließe sich ohne den alten Hauptschlüssel nie wieder öffnen
				$encryptedFiles = $this->getEncryptedFiles();
				if ($encryptedFiles !== []) {
					$this->reportEncryptedFiles($encryptedFiles, $output);
					return 1;
				}

				$this->appManager->disableApp('encryption');

				//Delete the files_encryption dir
				$filesEncryptionDir = $this->encUtil->getKeyStorageRoot();
				if ($filesEncryptionDir === '') {
					$this->rootView->deleteAll('files_encryption');
				} else {
					$this->rootView->deleteAll($filesEncryptionDir . '/files_encryption');
				}

				$this->util->removeEncryptionAppSettings();
				$output->writeln("\nDecryption completed\n");

				//Reencrypt again
				$this->appManager->enableApp('encryption');
				/** @phan-suppress-next-line PhanDeprecatedFunction */
				$this->appConfig->setValue('core', 'encryption_enabled', 'yes');
				/** @phan-suppress-next-line PhanDeprecatedFunction */
				$this->appConfig->setValue('encryption', 'useMasterKey', '1');

				$output->writeln("Waiting for creating new masterkey\n");

				//Get the EncryptAll object from factory
				$encryptAll = $this->encDecAllFactory->getEncryptAllObj();
				if ($encryptAll->createMasterKey() === false) {
					$output->writeln("<error>Error: masterkeys creation failed</error>");
					return 1;
				}
				$output->writeln("New masterkey created successfully\n");

				$output->writeln("Encryption started\n");
				/**
				 * We are reusing the encryptAll code but not the decryptAll. The reason being
				 * decryptAll finishes by encrypting. Which is not what we want. This will make
				 * things out of scope for this command. We want first the entire oC FS to be
				 * decrypted. Then re-encrypt the entire oC FS with the new master key generated.
				 */
				$encryptAll->encryptAll($input, $output);

				$output->writeln("\nEncryption completed successfully\n");
				$output->writeln("\n<info>Note: All users are required to relogin.</info>\n");
				return 0;
			} else {
				$output->writeln("The process is abandoned");
				return 2;
			}
		} else {
			$output->writeln("Master key is not enabled.\n");
			return 3;
		}
	}

	/**
	 * @return string[] Speicher und Pfad jeder Datei, die noch verschlüsselt ist
	 */
	private function getEncryptedFiles(): array {
		$query = $this->connection->getQueryBuilder();
		$result = $query->select('st.id', 'fc.path', 'fc.storage')
			->from('filecache', 'fc')
			->innerJoin('fc', 'storages', 'st', $query->expr()->eq('fc.storage', 'st.numeric_id'))
			->where($query->expr()->gte('fc.encrypted', $query->expr()->literal('1')))
			->execute();
		$files = $storages = [];
		while ($row = $result->fetch()) {
			if (!$this->isKeyFile((string)$row['id'], (string)$row['path']) && $this->isContentEncrypted((int)$row['storage'], (string)$row['path'])) {
				$files[] = $row['id'] . ': ' . $row['path'];
				$storages[(int)$row['storage']] = (string)$row['id'];
			}
		}
		$result->free();
		$this->unmountedStorages = \array_filter($storages, $this->isUnmounted(...), ARRAY_FILTER_USE_BOTH);
		return $files;
	}

	/**
	 * Kerne vor 11.1.5 vermerken auch offene Dateien als verschlüsselt, vor allem frühere Versionen aus der Zeit vor dem
	 * Einschalten. Entschlüsseln lassen die sich nie, einen Schlüssel brauchen sie aber auch nicht. Was sich nicht
	 * lesen lässt, zählt als verschlüsselt.
	 */
	private function isContentEncrypted(int $storageId, string $path): bool {
		try {
			if (!\array_key_exists($storageId, $this->rawStorages)) {
				$this->rawStorages[$storageId] = $this->getRawStorage($storageId);
			}
			$storage = $this->rawStorages[$storageId];
			if ($storage === null || !$storage->is_file($path)) {
				return true;
			}
			$handle = $storage->fopen($path, 'r');
			if (!\is_resource($handle)) {
				return true;
			}
			$block = (string)\stream_get_contents($handle, self::BLOCK_SIZE);
			\fclose($handle);
			if (\strlen($block) !== \min(self::BLOCK_SIZE, (int)$storage->filesize($path))) {
				return true;
			}
			// Dateien von ownCloud 7 und älter haben keinen Kopf, dafür endet jeder Block mit dieser Kennung
			return \str_starts_with($block, 'HBEGIN') || \substr($block, -24, 6) === '00iv00';
		} catch (\Throwable $e) {
			return true;
		}
	}

	/**
	 * Speicher unterhalb der Verschlüsselung, damit der Inhalt so ankommt, wie er abgelegt ist.
	 */
	private function getRawStorage(int $storageId): ?IStorage {
		foreach (\OC::$server->getMountProviderCollection()->getMountCache()->getMountsForStorageId($storageId) as $mountInfo) {
			Filesystem::initMountPoints($mountInfo->getUser()->getUID());
			$storage = \OC::$server->getMountManager()->find($mountInfo->getMountPoint())?->getStorage();
			if ($storage === null
				|| $storage->instanceOfStorage('\OCA\Files_Sharing\ISharedStorage')
				|| (int)$storage->getCache()->getNumericStorageId() !== $storageId) {
				continue;
			}
			while ($storage instanceof Wrapper) {
				$isEncryption = $storage instanceof EncryptionWrapper;
				$storage = $storage->getWrapperStorage();
				if ($isEncryption) {
					break;
				}
			}
			return $storage;
		}
		return null;
	}

	/**
	 * Entfernt jemand einen externen Speicher mit „$user“ in den Angaben, bleiben seine Einträge im Dateicache. Seine
	 * Dateien kann dann niemand mehr entschlüsseln, und der Befehl käme nie weiter. Persönliche Speicher und das
	 * Datenverzeichnis gehören nicht dazu: Deren Dateien braucht noch jemand, auch wenn sie gerade nicht eingehängt sind.
	 */
	private function isUnmounted(string $name, int $storageId): bool {
		return !\str_starts_with($name, 'home::')
			&& !\str_starts_with($name, 'object::')
			&& !$this->isDataDirectory($name)
			&& \OC::$server->getMountProviderCollection()->getMountCache()->getMountsForStorageId($storageId) === [];
	}

	private function isDataDirectory(string $storageId): bool {
		$dataDirectory = \rtrim((string)\OC::$server->getConfig()->getSystemValue('datadirectory', \OC::$SERVERROOT . '/data'), '/');
		return $storageId === Storage::adjustStorageId('local::' . $dataDirectory . '/');
	}

	/**
	 * Schlüsseldateien sind selbst nie verschlüsselt, tragen aus alten Versionen aber manchmal das Kennzeichen. Ein
	 * Ordner namens files_encryption unter files/ oder auf einem externen Speicher gehört dagegen dem Nutzer.
	 */
	private function isKeyFile(string $storageId, string $path): bool {
		if (\str_starts_with($storageId, 'home::') || \str_starts_with($storageId, 'object::user:')) {
			return \str_starts_with($path, 'files_encryption/');
		}
		$isRoot = $this->isDataDirectory($storageId) || \str_starts_with($storageId, 'object::store:');
		return $isRoot && \preg_match('#^([^/]+/)?files_encryption/#', $path) === 1;
	}

	/**
	 * @param string[] $files
	 */
	private function reportEncryptedFiles(array $files, OutputInterface $output): void {
		$output->writeln('');
		$output->writeln('<error>The master key has not been replaced, because these files are still encrypted with it:</error>');
		foreach (\array_slice($files, 0, self::MAX_REPORTED_FILES) as $file) {
			$output->writeln('    ' . OutputFormatter::escape($file));
		}
		if (\count($files) > self::MAX_REPORTED_FILES) {
			$output->writeln('    ... and ' . (\count($files) - self::MAX_REPORTED_FILES) . ' more');
		}
		$output->writeln('');
		$output->writeln('The existing master key is still in place, nothing has been deleted. Solve the problems listed above and run the command again.');
		$output->writeln('Nobody should work on the server meanwhile, switch on the single user mode if necessary.');
		$output->writeln(OutputFormatter::escape('"occ encryption:fix-encrypted-version <user>" repairs many damaged files. Versions and deleted files that nobody needs any more '
			. 'can be removed with "occ versions:cleanup <user>" and "occ trashbin:cleanup <user>".'));
		if ($this->unmountedStorages !== []) {
			$output->writeln('');
			$output->writeln('These storages are not mounted for any user, for example because an external storage has been removed:');
			foreach ($this->unmountedStorages as $id => $name) {
				$output->writeln('    ' . $id . '  ' . OutputFormatter::escape($name));
			}
			$output->writeln(OutputFormatter::escape('If they are gone for good, run "occ files:remove-storage <number>" for each of them. '
				. 'This removes them from the file list only: files left on such a storage stay encrypted and cannot be opened with the new master key.'));
			$output->writeln('');
		}
		$output->writeln('To keep the existing master key instead, run "occ encryption:encrypt-all".');
	}
}
