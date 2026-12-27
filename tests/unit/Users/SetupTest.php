<?php
/**
 * @author Björn Schießle <bjoern@schiessle.org>
 * @author Clark Tomlinson <fallen013@gmail.com>
 * @author Joas Schilling <coding@schilljs.com>
 * @author Thomas Müller <thomas.mueller@tmit.eu>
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

namespace OCA\Encryption\Tests\Users;

use OCA\Encryption\Exceptions\PublicKeyMissingException;
use OCA\Encryption\KeyPairGuard;
use OCA\Encryption\Users\Setup;
use Test\TestCase;

class SetupTest extends TestCase {
	/**
	 * @var \OCA\Encryption\KeyManager|\PHPUnit\Framework\MockObject\MockObject
	 */
	private $keyManagerMock;
	/**
	 * @var \OCA\Encryption\Crypto\Crypt|\PHPUnit\Framework\MockObject\MockObject
	 */
	private $cryptMock;
	/**
	 * @var Setup
	 */
	private $instance;
	/**
	 * @var \OCP\ILogger|\PHPUnit\Framework\MockObject\MockObject
	 */
	private $logMock;
	/**
	 * @var KeyPairGuard|\PHPUnit\Framework\MockObject\MockObject
	 */
	private $keyPairGuardMock;

	protected function setUp(): void {
		parent::setUp();
		$logMock = $this->createMock('OCP\ILogger');
		$this->logMock = $logMock;
		$userSessionMock = $this->getMockBuilder('OCP\IUserSession')
			->disableOriginalConstructor()
			->getMock();
		$this->cryptMock = $this->getMockBuilder('OCA\Encryption\Crypto\Crypt')
			->disableOriginalConstructor()
			->getMock();

		$this->keyManagerMock = $this->getMockBuilder('OCA\Encryption\KeyManager')
			->disableOriginalConstructor()
			->getMock();

		$this->keyPairGuardMock = $this->createMock(KeyPairGuard::class);
		$this->keyPairGuardMock->method('runExclusively')->willReturnCallback(
			static fn (string $name, callable $action) => $action()
		);

		/** @var \OCP\ILogger $logMock */
		/** @var \OCP\IUserSession $userSessionMock */
		$this->instance = new Setup(
			$logMock,
			$userSessionMock,
			$this->cryptMock,
			$this->keyManagerMock,
			$this->keyPairGuardMock
		);
	}

	public function testSetupSystem() {
		$this->keyManagerMock->expects($this->once())->method('validateShareKey');
		$this->keyManagerMock->expects($this->once())->method('validateMasterKey');

		$this->instance->setupSystem();
	}

	/**
	 * @dataProvider dataTestSetupUser
	 *
	 * @param bool $hasKeys
	 * @param bool $expected
	 */
	public function testSetupUser($hasKeys, $expected) {
		// fehlt das Paar, wird unter der Sperre noch einmal nachgesehen
		$this->keyManagerMock->expects($this->exactly($hasKeys ? 1 : 2))->method('userHasKeys')
			->with('uid')->willReturn($hasKeys);

		if ($hasKeys) {
			$this->keyManagerMock->expects($this->never())->method('storeKeyPair');
		} else {
			$keyPair = ['publicKey' => 'publicKey', 'privateKey' => 'privateKey'];
			$this->cryptMock->expects($this->once())->method('createKeyPair')->willReturn($keyPair);
			$this->keyManagerMock->expects($this->once())->method('storeKeyPair')
				->with('uid', 'password', $keyPair)->willReturn(true);
		}

		$this->assertSame(
			$expected,
			$this->instance->setupUser('uid', 'password')
		);
	}

	public function dataTestSetupUser() {
		return [
			[true, true],
			[false, true]
		];
	}

	/**
	 * Mehrere Anfragen gleichzeitig bei der ersten Anmeldung: Die andere war schneller.
	 */
	public function testSetupUserKeepsTheKeyPairOfAnotherRequest() {
		$this->keyManagerMock->expects($this->exactly(2))->method('userHasKeys')
			->willReturnOnConsecutiveCalls(false, true);
		$this->keyPairGuardMock->expects($this->once())->method('runExclusively')->with('user/uid');
		$this->cryptMock->expects($this->never())->method('createKeyPair');
		$this->keyManagerMock->expects($this->never())->method('storeKeyPair');

		$this->assertTrue($this->instance->setupUser('uid', 'password'));
	}

	/**
	 * Die andere Anfrage hat erst einen der beiden Schlüssel geschrieben.
	 */
	public function testSetupUserWaitsForTheSecondKey() {
		$calls = 0;
		$this->keyManagerMock->expects($this->exactly(2))->method('userHasKeys')
			->willReturnCallback(function () use (&$calls) {
				if (++$calls === 1) {
					throw new PublicKeyMissingException('uid');
				}
				return true;
			});
		$this->keyManagerMock->expects($this->never())->method('storeKeyPair');

		$this->assertTrue($this->instance->setupUser('uid', 'password'));
	}

	/**
	 * Fehlt der zweite Schlüssel auf Dauer, bleibt es ein Fehler.
	 *
	 * @dataProvider dataAnyPassword
	 */
	public function testSetupUserWithHalfAKeyPair($password) {
		$this->keyManagerMock->method('userHasKeys')->willThrowException(new PublicKeyMissingException('uid'));
		$this->keyManagerMock->expects($this->never())->method('storeKeyPair');

		$this->expectException(PublicKeyMissingException::class);
		$this->instance->setupUser('uid', $password);
	}

	public function dataAnyPassword() {
		return [['password'], [null], ['']];
	}

	public function dataLoginWithoutPassword() {
		return [
			'OAuth2 (null)' => [null],
			'OpenID Connect, Token ohne Kennwort (leer)' => [''],
		];
	}

	/**
	 * Anmeldung ohne Kennwort (OAuth2, OpenID Connect, Token): kein Schlüsselpaar
	 * mit leerem Kennwort anlegen. Der private Schlüssel läge sonst faktisch
	 * ungeschützt da und passte nach der nächsten Web-Anmeldung nicht mehr.
	 *
	 * @dataProvider dataLoginWithoutPassword
	 */
	public function testSetupUserWithoutPasswordCreatesNoKeyPair($password) {
		$this->keyManagerMock->expects($this->once())->method('userHasKeys')
			->with('uid')->willReturn(false);
		$this->cryptMock->expects($this->never())->method('createKeyPair');
		$this->keyManagerMock->expects($this->never())->method('storeKeyPair');
		$this->logMock->expects($this->once())->method('warning');

		$this->assertFalse($this->instance->setupUser('uid', $password));
	}

	/**
	 * @dataProvider dataLoginWithoutPassword
	 */
	public function testSetupUserWithoutPasswordKeepsExistingKeys($password) {
		$this->keyManagerMock->expects($this->once())->method('userHasKeys')
			->with('uid')->willReturn(true);
		$this->keyManagerMock->expects($this->never())->method('storeKeyPair');
		$this->logMock->expects($this->never())->method('warning');

		$this->assertTrue($this->instance->setupUser('uid', $password));
	}

	public function testSetupUserWithoutUid() {
		$this->keyManagerMock->expects($this->never())->method('userHasKeys');
		$this->keyManagerMock->expects($this->never())->method('storeKeyPair');

		$this->assertFalse($this->instance->setupUser(null, 'password'));
		$this->assertFalse($this->instance->setupUser('', 'password'));
	}
}
