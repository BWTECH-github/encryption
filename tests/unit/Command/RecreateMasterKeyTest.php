<?php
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

namespace OCA\Encryption\Tests\Command;

use OC\Encryption\DecryptAll;
use OC\Files\View;
use OCA\Encryption\Command\RecreateMasterKey;
use OCA\Encryption\Crypto\EncryptAll;
use OCA\Encryption\Factory\EncDecAllFactory;
use OCA\Encryption\Util;
use OC\Files\Cache\Cache;
use OCP\App\IAppManager;
use OCP\IAppConfig;
use Symfony\Component\Console\Application;
use Symfony\Component\Console\Tester\CommandTester;
use Test\TestCase;
use Test\Traits\UserTrait;

/**
 * Class RecreateMasterKeyTest
 *
 * @group DB
 *
 * @package OCA\Encryption\Tests\Command
 */
class RecreateMasterKeyTest extends TestCase {
	use UserTrait;

	/** @var View | \PHPUnit\Framework\MockObject\MockObject  */
	protected $rootView;

	/** @var Util | \PHPUnit\Framework\MockObject\MockObject  */
	protected $util;

	/** @var \OC\Encryption\Util | \PHPUnit\Framework\MockObject\MockObject */
	protected $encUitl;

	/** @var  IAppManager | \PHPUnit\Framework\MockObject\MockObject */
	protected $appManager;

	/** @var  IAppConfig | \PHPUnit\Framework\MockObject\MockObject */
	protected $appConfig;

	/** @var  \Symfony\Component\Console\Output\OutputInterface | \PHPUnit\Framework\MockObject\MockObject */
	protected $output;

	/** @var  \Symfony\Component\Console\Input\InputInterface | \PHPUnit\Framework\MockObject\MockObject */
	protected $input;

	/** @var EncDecAllFactory | \PHPUnit\Framework\MockObject\MockObject */
	private $encdecAllFactory;

	/** @var  RecreateMasterKey */
	protected $recreateMasterKey;

	private $commandTester;

	/** @var Cache[] */
	private $caches = [];

	public function setUp(): void {
		parent::setUp();

		$this->rootView = $this->getMockBuilder('OC\Files\View')
		->disableOriginalConstructor()->getMock();
		$this->util = $this->getMockBuilder('OCA\Encryption\Util')
		->disableOriginalConstructor()->getMock();
		$this->encUitl = $this->getMockBuilder('OC\Encryption\Util')
		->disableOriginalConstructor()->getMock();
		$this->encUitl->method('getKeyStorageRoot')->willReturn('');
		$this->appManager = $this->getMockBuilder('OCP\App\IAppManager')
		->disableOriginalConstructor()->getMock();
		$this->appConfig = $this->getMockBuilder('OCP\IAppConfig')
		->disableOriginalConstructor()->getMock();
		$this->questionHelper = $this->getMockBuilder('Symfony\Component\Console\Helper\QuestionHelper')
			->disableOriginalConstructor()->getMock();
		$this->input = $this->getMockBuilder('Symfony\Component\Console\Input\InputInterface')
		->disableOriginalConstructor()->getMock();
		$this->output = $this->getMockBuilder('Symfony\Component\Console\Output\OutputInterface')
		->disableOriginalConstructor()->getMock();

		$this->userInterface = $this->getMockBuilder('OCP\UserInterface')
			->disableOriginalConstructor()->getMock();

		$this->output->expects($this->any())->method('getFormatter')
			->willReturn($this->createMock('\Symfony\Component\Console\Formatter\OutputFormatterInterface'));

		$this->encdecAllFactory = $this->createMock(EncDecAllFactory::class);

		$recreateMasterKeyCommand = new RecreateMasterKey(
			$this->rootView,
			$this->util,
			$this->encUitl,
			$this->appManager,
			$this->appConfig,
			$this->encdecAllFactory,
			\OC::$server->getDatabaseConnection()
		);

		$this->commandTester = new CommandTester($recreateMasterKeyCommand);
	}

	public function tearDown(): void {
		foreach ($this->caches as $cache) {
			$cache->clear();
		}
		$query = \OC::$server->getDatabaseConnection()->getQueryBuilder();
		$query->delete('mounts')->where($query->expr()->eq('user_id', $query->createNamedParameter('recreate_mount')))->execute();
		\OC_Util::tearDownFS(); // das angelegte Konto lässt sich nur löschen, wenn sein Speicher nicht mehr eingehängt ist
		parent::tearDown();
	}

	private function addEncryptedFile(string $storageId, string $path): void {
		$cache = new Cache($storageId);
		$this->caches[] = $cache;
		$cache->put($path, ['size' => 1, 'mtime' => 1, 'mimetype' => 'text/plain', 'encrypted' => true, 'encryptedVersion' => 2]);
	}

	public function testRecreateMasterKey() {
		$this->util->method('isMasterKeyEnabled')
			->willReturn(true);

		$decryptAll = $this->createMock(DecryptAll::class);
		$decryptAll->expects($this->once())
			->method('decryptAll');

		$encryptAll = $this->createMock(EncryptAll::class);
		$encryptAll->method('createMasterKey')
			->willReturn(true);
		$encryptAll->expects($this->once())
			->method('encryptAll');

		$this->encdecAllFactory->method('getDecryptAllObj')
			->willReturn($decryptAll);
		$this->encdecAllFactory->method('getEncryptAllObj')
			->willReturn($encryptAll);
		$this->rootView->expects($this->once())->method('deleteAll')->with('files_encryption');

		$this->commandTester->execute([
			'--yes' => 'y'
		]);

		$this->assertEquals(0, $this->commandTester->getStatusCode());
	}

	public function dataEncryptedFiles() {
		return [
			'file' => ['home::recreate_test', 'files/document.odt', false],
			'version' => ['home::recreate_test', 'files_versions/document.odt.v1700000000', false],
			'external storage' => ['local::/mnt/recreate_test/', 'document.odt', false],
			'folder of the user' => ['home::recreate_test', 'files/files_encryption/document.odt', false],
			'folder on an external storage' => ['local::/mnt/recreate_test/', 'files_encryption/document.odt', false],
			'key of a file' => ['home::recreate_test', 'files_encryption/keys/files/document.odt/OC_DEFAULT_MODULE/fileKey', true],
		];
	}

	/**
	 * Vorher löschte der Befehl alle Schlüssel, auch wenn sich Dateien nicht entschlüsseln ließen. Diese waren verloren.
	 *
	 * @dataProvider dataEncryptedFiles
	 */
	public function testKeepsTheMasterKeyWhileFilesNeedIt(string $storageId, string $path, bool $replaced) {
		$this->addEncryptedFile($storageId, $path);
		$this->util->method('isMasterKeyEnabled')->willReturn(true);
		$this->encdecAllFactory->method('getDecryptAllObj')->willReturn($this->createMock(DecryptAll::class));
		$encryptAll = $this->createMock(EncryptAll::class);
		$encryptAll->method('createMasterKey')->willReturn(true);
		$this->encdecAllFactory->method('getEncryptAllObj')->willReturn($encryptAll);

		$this->rootView->expects($this->exactly($replaced ? 1 : 0))->method('deleteAll');
		$this->appManager->expects($this->exactly($replaced ? 1 : 0))->method('disableApp');
		$this->util->expects($this->exactly($replaced ? 1 : 0))->method('removeEncryptionAppSettings');

		$this->commandTester->execute(['--yes' => 'y']);

		$this->assertSame($replaced ? 0 : 1, $this->commandTester->getStatusCode());
		if (!$replaced) {
			$this->assertStringContainsString("$storageId: $path", $this->commandTester->getDisplay());
		}
	}

	public function dataStoragesWithoutMount() {
		return [
			'removed external storage' => ['amazon::heim-recreate_test', 'document.odt', false, true],
			'removed local storage' => ['local::/mnt/recreate_test/', 'document.odt', false, true],
			'external storage in use' => ['amazon::heim-recreate_test', 'document.odt', true, false],
			'home of a user' => ['home::recreate_test', 'files/document.odt', false, false],
			'home on object storage' => ['object::user:recreate_test', 'files/document.odt', false, false],
		];
	}

	/**
	 * Vorher kam niemand weiter, der einen externen Speicher mit „$user“ entfernt hatte: Seine Dateien stehen noch im
	 * Dateicache, entschlüsseln kann sie niemand mehr.
	 *
	 * @dataProvider dataStoragesWithoutMount
	 */
	public function testNamesStoragesThatAreGone(string $storageId, string $path, bool $mounted, bool $named): void {
		$this->addEncryptedFile($storageId, $path);
		$id = (int)\end($this->caches)->getNumericStorageId();
		if ($mounted) {
			\OC::$server->getDatabaseConnection()->insertIfNotExist('*PREFIX*mounts', ['storage_id' => $id, 'root_id' => 1, 'user_id' => $this->createUser('recreate_mount')->getUID(), 'mount_point' => '/recreate_mount/files/Extern/']);
		}
		$this->util->method('isMasterKeyEnabled')->willReturn(true);
		$this->encdecAllFactory->method('getDecryptAllObj')->willReturn($this->createMock(DecryptAll::class));

		$this->commandTester->execute(['--yes' => 'y']);

		$this->assertSame(1, $this->commandTester->getStatusCode());
		$this->assertSame($named, \str_contains($this->commandTester->getDisplay(), "    $id  $storageId\n"), $this->commandTester->getDisplay());
		$this->assertSame($named, \str_contains($this->commandTester->getDisplay(), 'occ files:remove-storage'));
	}

	/** Ohne den Eintrag des Datenverzeichnisses verlöre der Server die Übersicht über seine eigenen Dateien */
	public function testNeverSuggestsToRemoveTheDataDirectory(): void {
		$dataDirectory = \rtrim(\OC::$server->getConfig()->getSystemValue('datadirectory', \OC::$SERVERROOT . '/data'), '/');
		$cache = new Cache('local::' . $dataDirectory . '/');
		// Frühere Testklassen leeren die Tabelle der Speicher, der Kern behält die Nummer im Speicher
		\OC::$server->getDatabaseConnection()->insertIfNotExist('*PREFIX*storages', ['numeric_id' => $cache->getNumericStorageId(), 'id' => 'local::' . $dataDirectory . '/', 'available' => 1], ['id']);
		$cache->put('recreate_test.odt', ['size' => 1, 'mtime' => 1, 'mimetype' => 'text/plain', 'encrypted' => true, 'encryptedVersion' => 2]);
		$this->util->method('isMasterKeyEnabled')->willReturn(true);
		$this->encdecAllFactory->method('getDecryptAllObj')->willReturn($this->createMock(DecryptAll::class));

		try {
			$this->commandTester->execute(['--yes' => 'y']);
		} finally {
			$cache->remove('recreate_test.odt');
		}

		$this->assertStringContainsString('recreate_test.odt', $this->commandTester->getDisplay());
		$this->assertStringNotContainsString('files:remove-storage', $this->commandTester->getDisplay());
	}

	public function dataContentOfMarkedFiles() {
		return [
			'not encrypted' => ['offener Inhalt', true],
			'empty' => ['', true],
			'encrypted' => ['HBEGIN:oc_encryption_module:OC_DEFAULT_MODULE:cipher:AES-256-CTR:HEND', false],
			'encrypted by ownCloud 7' => [\str_repeat('x', 8168) . '00iv00' . \str_repeat('i', 16) . 'xx' . 'weiter', false],
			'missing' => [null, false],
		];
	}

	/**
	 * Kerne vor 11.1.5 vermerken die Versionen von Dateien aus der Zeit vor dem Einschalten als verschlüsselt. Ihr Inhalt ist
	 * offen, der Befehl darf an ihnen nicht für immer scheitern.
	 *
	 * @dataProvider dataContentOfMarkedFiles
	 */
	public function testOnlyEncryptedContentNeedsTheMasterKey(?string $content, bool $replaced): void {
		$user = $this->createUser('recreate_content');
		\OC::$server->getEncryptionManager()->setupStorage();
		\OC_Util::tearDownFS();
		\OC_Util::setupFS($user->getUID());
		$home = \OC\Files\Filesystem::getStorage('/' . $user->getUID() . '/');
		$file = $user->getHome() . '/files_versions/a.txt.v1700000000';
		@\mkdir(\dirname($file), 0777, true);
		if ($content !== null) {
			\file_put_contents($file, $content);
		}
		$this->caches[] = $home->getCache();
		$home->getCache()->put('files_versions/a.txt.v1700000000', ['size' => 0, 'mtime' => 1, 'mimetype' => 'text/plain', 'encrypted' => true, 'encryptedVersion' => 1]);
		$this->util->method('isMasterKeyEnabled')->willReturn(true);
		$this->encdecAllFactory->method('getDecryptAllObj')->willReturn($this->createMock(DecryptAll::class));
		$encryptAll = $this->createMock(EncryptAll::class);
		$encryptAll->method('createMasterKey')->willReturn(true);
		$this->encdecAllFactory->method('getEncryptAllObj')->willReturn($encryptAll);
		$this->rootView->expects($this->exactly($replaced ? 1 : 0))->method('deleteAll');

		$this->commandTester->execute(['--yes' => 'y']);

		$this->assertSame($replaced ? 0 : 1, $this->commandTester->getStatusCode(), $this->commandTester->getDisplay());
	}

	public function testMasterKeyRecreateFailed() {
		$this->util->method('isMasterKeyEnabled')
			->willReturn(true);

		$decryptAll = $this->createMock(DecryptAll::class);
		$decryptAll->expects($this->once())
			->method('decryptAll');

		$encryptAll = $this->createMock(EncryptAll::class);
		$encryptAll->method('createMasterKey')
			->willReturn(false);

		$this->encdecAllFactory->method('getDecryptAllObj')
			->willReturn($decryptAll);
		$this->encdecAllFactory->method('getEncryptAllObj')
			->willReturn($encryptAll);

		$this->commandTester->execute([
			'--yes' => 'y'
		]);

		$this->assertEquals(1, $this->commandTester->getStatusCode());
	}

	public function testMasterKeyNotEnabled() {
		$this->util->method('isMasterKeyEnabled')
			->willReturn(false);

		$this->commandTester->execute([
			'--yes' => 'y'
		]);

		$this->assertEquals(3, $this->commandTester->getStatusCode());
	}

	public function testAbandonProcess() {
		$this->util->method('isMasterKeyEnabled')
			->willReturn(true);

		$application = new Application();
		$recreateCmd = new RecreateMasterKey(
			$this->rootView,
			$this->util,
			$this->encUitl,
			$this->appManager,
			$this->appConfig,
			$this->encdecAllFactory,
			\OC::$server->getDatabaseConnection()
		);
		$application->add($recreateCmd);

		$command = $application->find('encryption:recreate-master-key');

		$commandTester = new CommandTester($command);

		$commandTester->setInputs(['n']);

		$commandTester->execute([]);
		$this->assertEquals(2, $commandTester->getStatusCode());
	}
}
