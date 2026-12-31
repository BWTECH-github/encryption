<?php

declare(strict_types=1);
/**
 * @author Sujith Haridasan <sharidasan@owncloud.com>
 * @author Ilja Neumann <ineumann@owncloud.com>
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

use OC\Files\View;
use OC\HintException;
use OCA\Encryption\Util;
use OCP\Files\IRootFolder;
use OCP\Files\StorageNotAvailableException;
use OCP\IUserManager;
use OCP\IUserSession;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class FixEncryptedVersion extends Command {
	public function __construct(
		private readonly IRootFolder $rootFolder,
		private readonly IUserManager $userManager,
		private readonly View $view,
		private readonly IUserSession $userSession,
		private readonly Util $util
	) {
		parent::__construct();
	}

	#[\Override]
	protected function configure(): void {
		parent::configure();

		$this
			->setName('encryption:fix-encrypted-version')
			->setDescription('Fix the encrypted version if the encrypted file(s) are not downloadable.')
			->addArgument(
				'user',
				InputArgument::REQUIRED,
				'The id of the user whose files need fixing'
			)->addOption(
				'path',
				'p',
				InputArgument::OPTIONAL,
				'Limit files to fix with path, e.g., --path="/Music/Artist". If path indicates a directory, all the files inside directory will be fixed.'
			)->addOption(
				'increment-range',
				'i',
				InputArgument::OPTIONAL,
				'Find the correct version of the file to verify the signature. Searches in increments from -n to +n.',
				'5'
			);
	}

	#[\Override]
	protected function execute(InputInterface $input, OutputInterface $output): int {
		$user = $input->getArgument('user');
		if (!\is_string($user) || $user === '') {
			$output->writeln("<error>No user id provided.</error>\n");
			return 1;
		}

		if ($this->userManager->get($user) === null) {
			$output->writeln("<error>User id $user does not exist. Please provide a valid user id</error>");
			return 1;
		}

		if (!$this->util->isMasterKeyEnabled()) {
			// Dateien mit Benutzerschlüsseln öffnet nur, wer sich mit seinem Kennwort anmeldet. Hier schlüge jeder Versuch
			// fehl, auch bei gesunden Dateien, und nach einem Abbruch behielte eine davon eine falsche Nummer
			$output->writeln('<error>This command only works with the master key. Files encrypted with user keys can only be opened by their users.</error>');
			return 1;
		}

		$pathToWalk = "/$user/files";
		$pathOption = \trim((string)$input->getOption('path'), '/');
		if ($pathOption !== "") {
			$pathToWalk = "$pathToWalk/$pathOption";
		}

		$increment = \intval($input->getOption('increment-range'));
		if ($increment === 0 || $increment < 0) {
			$output->writeln("<error>Invalid increment value: $increment. Must be a positive integer.</error>");
			return 1;
		}

		return $this->walkPathOfUser($user, $pathToWalk, $output, $increment);
	}

	/**
	 * @param int $incrRange Range of versions to try (upper/lower bound)
	 * @return int 0 for success, 1 for error
	 */
	private function walkPathOfUser(string $user, string $path, OutputInterface $output, int $incrRange): int {
		// Das Dateisystem wird ohne angemeldeten Nutzer eingerichtet: Der
		// Verschlüsselungs-Wrapper merkt sich beim Einrichten den Sitzungsnutzer.
		// Ohne ihn öffnet das Modul den Hauptschlüssel selbst; mit ihm erwartet
		// es den Schlüssel, den erst eine Anmeldung in die Sitzung legt - und
		// den gibt es auf der Kommandozeile nicht.
		$this->setupUserFs($user);
		// Danach als der angegebene Nutzer weiterarbeiten: Speicher außerhalb des
		// Home-Verzeichnisses (lokale und externe Einhängungen) lesen ihren
		// Besitzer erst beim Zugriff aus der Sitzung (Common::getOwner()), und
		// die Schlüsselablage bricht ohne Besitzer mit NoUserException ab.
		$previousUser = $this->userSession->getUser();
		$this->userSession->setUser($this->userManager->get($user));
		try {
			return $this->walkPath($path, $output, $incrRange);
		} finally {
			$this->userSession->setUser($previousUser);
		}
	}

	/**
	 * @param int $incrRange Range of versions to try (upper/lower bound)
	 * @return int 0 for success, 1 for error
	 */
	private function walkPath(string $path, OutputInterface $output, int $incrRange): int {
		if (!$this->view->file_exists($path)) {
			$output->writeln("<error>Path $path does not exist. Please provide a valid path.</error>");
			return 1;
		}

		if ($this->view->is_file($path)) {
			$output->writeln("Verifying the content of file $path");
			$this->verifyFileContent($path, $output, $incrRange);
			return 0;
		}
		$directories = [];
		$directories[] = $path;
		while ($root = \array_pop($directories)) {
			try {
				$directoryContent = $this->view->getDirectoryContent($root);
			} catch (StorageNotAvailableException $e) {
				$output->writeln("<comment>Skipping $root: storage not available</comment>");
				continue;
			}
			foreach ($directoryContent as $file) {
				$path = $root . '/' . $file['name'];
				// Einhängungen ohne Backend (etwa nach einem Umzug) bleiben als
				// nicht verfügbar stehen - überspringen statt abbrechen
				try {
					$isDir = $this->view->is_dir($path);
				} catch (StorageNotAvailableException $e) {
					$output->writeln("<comment>Skipping $path: storage not available</comment>");
					continue;
				}
				if ($isDir) {
					$directories[] = $path;
				} else {
					$output->writeln("Verifying the content of file $path");
					$this->verifyFileContent($path, $output, $incrRange);
				}
			}
		}
		return 0;
	}

	/**
	 * @param int $incrRange Range of versions to try (upper/lower bound)
	 * @param bool $ignoreCorrectEncVersionCall setting this variable to false avoids recursion
	 */
	private function verifyFileContent(string $path, OutputInterface $output, int $incrRange, bool $ignoreCorrectEncVersionCall = true): bool {
		try {
			/**
			 * In encryption, the files are read in a block size of 8192 bytes
			 * Read block size of 8192 and a bit more (808 bytes)
			 * If there is any problem, the first block should throw the signature
			 * mismatch error. Which as of now, is enough to proceed ahead to
			 * correct the encrypted version.
			 */
			$handle = $this->view->fopen($path, 'rb');

			if (!\is_resource($handle)) {
				$output->writeln("<error>Could not open file $path</error>");
				return false;
			}

			if (\fread($handle, 9001) !== false) {
				$output->writeln("<info>The file $path is: OK</info>");
			}

			\fclose($handle);

			return true;
		} catch (StorageNotAvailableException $e) {
			$output->writeln("<comment>Skipping $path: storage not available</comment>");
			return false;
		} catch (HintException $e) {
			if (isset($handle) && \is_resource($handle)) {
				\fclose($handle);
			}
			\OC::$server->getLogger()->warning("Issue: " . $e->getMessage());
			//If allowOnce is set to false, this becomes recursive.
			if ($ignoreCorrectEncVersionCall === true) {
				//Lets rectify the file by correcting encrypted version
				$output->writeln("<info>Attempting to fix the path: $path</info>");
				return $this->correctEncryptedVersion($path, $output, $incrRange);
			}
			return false;
		} catch (\Throwable $e) {
			// Etwa eine Datei, die nur als verschlüsselt vermerkt ist: owncloud.online berichtigt den Eintrag ab 11.1.5 beim
			// ersten Zugriff und lehnt nur diesen ab. Bis 11.1.4 endete der ganze Lauf an einer solchen Datei.
			if ($ignoreCorrectEncVersionCall === true) {
				return $this->verifyFileContent($path, $output, $incrRange, false);
			}
			$output->writeln("<error>Could not read file $path: {$e->getMessage()}</error>");
			return false;
		}
	}

	/**
	 * @param int $incrRange Range of versions to try (upper/lower bound)
	 */
	private function correctEncryptedVersion(string $path, OutputInterface $output, int $incrRange): bool {
		$fileInfo = $this->view->getFileInfo($path);
		$fileId = $fileInfo->getId();
		$encryptedVersion = $fileInfo->getEncryptedVersion();
		$wrongEncryptedVersion = $encryptedVersion;

		$storage = $fileInfo->getStorage();

		$cache = $storage->getCache();
		$fileCache = $cache->get($fileId);

		if ($storage->instanceOfStorage('OCA\Files_Sharing\ISharedStorage')) {
			$output->writeln("<info>The file: $path is a share. Hence kindly fix this by running the script for the owner of share</info>");
			return true;
		}

		// Save original encrypted version so we can restore it if decryption fails with all version
		$originalEncryptedVersion = $encryptedVersion;
		if ($encryptedVersion >= 0) {
			//test by decrementing the value till 1 and if nothing works try incrementing
			$encryptedVersion--;
			while ($encryptedVersion > 0) {
				$cacheInfo = ['encryptedVersion' => $encryptedVersion, 'encrypted' => $encryptedVersion];
				$cache->put($fileCache->getPath(), $cacheInfo);
				$output->writeln("<info>Decrement the encrypted version to $encryptedVersion</info>");
				if ($this->verifyFileContent($path, $output, $incrRange, false) === true) {
					$output->writeln("<info>Fixed the file: $path with version " . $encryptedVersion . "</info>");
					return true;
				}
				$encryptedVersion--;
			}

			//So decrementing did not work. Now lets increment. Max increment is till $incrRange
			$increment = 1;
			while ($increment <= $incrRange) {
				/**
				 * The wrongEncryptedVersion would not be incremented so nothing to worry about here.
				 * Only the newEncryptedVersion is incremented.
				 * For example if the wrong encrypted version is 4 then
				 * cycle1 -> newEncryptedVersion = 5 ( 4 + 1)
				 * cycle2 -> newEncryptedVersion = 6 ( 4 + 2)
				 * cycle3 -> newEncryptedVersion = 7 ( 4 + 3)
				 */
				$newEncryptedVersion = $wrongEncryptedVersion + $increment;

				$cacheInfo = ['encryptedVersion' => $newEncryptedVersion, 'encrypted' => $newEncryptedVersion];
				$cache->put($fileCache->getPath(), $cacheInfo);
				$output->writeln("<info>Increment the encrypted version to $newEncryptedVersion</info>");
				if ($this->verifyFileContent($path, $output, $incrRange, false) === true) {
					$output->writeln("<info>Fixed the file: $path with version " . $newEncryptedVersion . "</info>");
					return true;
				}
				$increment++;
			}
		}

		$cacheInfo = ['encryptedVersion' => $originalEncryptedVersion, 'encrypted' => $originalEncryptedVersion];
		$cache->put($fileCache->getPath(), $cacheInfo);
		$output->writeln("<info>No fix found for $path, restored version to original: $originalEncryptedVersion</info>");

		return false;
	}

	/**
	 * Setup user file system
	 */
	private function setupUserFs(string $uid): void {
		\call_user_func(['OC_Util', 'tearDownFS']);
		\call_user_func(['OC_Util', 'setupFS'], $uid);
	}
}
