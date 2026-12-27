<?php

declare(strict_types=1);
/**
 * @copyright Copyright (c) 2026, BW-Tech GmbH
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

namespace OCA\Encryption\Tests;

use OCA\Encryption\KeyPairGuard;
use OCP\Lock\ILockingProvider;
use OCP\Lock\LockedException;
use Test\TestCase;

/**
 * @group DB
 */
class KeyPairGuardTest extends TestCase {
	private const KEY_ID = 'master_test';

	/** @var ILockingProvider | \PHPUnit\Framework\MockObject\MockObject */
	private $lockingProvider;
	private KeyPairGuard $instance;

	public function setUp(): void {
		parent::setUp();
		$this->lockingProvider = $this->createMock(ILockingProvider::class);
		$this->instance = new KeyPairGuard(
			$this->lockingProvider,
			\OC::$server->getConfig(),
			\OC::$server->getDatabaseConnection(),
			200
		);
	}

	public function tearDown(): void {
		\OC::$server->getConfig()->deleteAppValue('encryption', 'created.' . self::KEY_ID);
		parent::tearDown();
	}

	public function testRunExclusively() {
		$this->lockingProvider->expects($this->once())->method('acquireLock')->with($this->anything(), ILockingProvider::LOCK_EXCLUSIVE);
		$this->lockingProvider->expects($this->once())->method('releaseLock')->with($this->anything(), ILockingProvider::LOCK_EXCLUSIVE);

		$this->assertSame('result', $this->instance->runExclusively(self::KEY_ID, static fn () => 'result'));
	}

	public function testLockIsReleasedAfterAnError() {
		$this->lockingProvider->expects($this->once())->method('releaseLock');

		$this->expectException(\RuntimeException::class);
		$this->instance->runExclusively(self::KEY_ID, static function () {
			throw new \RuntimeException('failed');
		});
	}

	public function testWaitsForAnotherRequest() {
		$attempts = 0;
		$this->lockingProvider->method('acquireLock')->willReturnCallback(function ($path) use (&$attempts) {
			if (++$attempts < 3) {
				throw new LockedException($path);
			}
		});

		$this->assertTrue($this->instance->runExclusively(self::KEY_ID, static fn () => true));
		$this->assertSame(3, $attempts);
	}

	public function testDoesNotWaitForever() {
		$this->lockingProvider->method('acquireLock')->willThrowException(new LockedException('path'));
		$this->lockingProvider->expects($this->never())->method('releaseLock');

		$this->expectException(LockedException::class);
		$this->instance->runExclusively(self::KEY_ID, function () {
			$this->fail('Another request is still at it');
		});
	}

	public function testRemembersCreatedKeyPairs() {
		$this->assertFalse($this->instance->isMarkedAsCreated(self::KEY_ID));
		$this->assertFalse($this->instance->wasCreatedMeanwhile(self::KEY_ID));

		$this->instance->markAsCreated(self::KEY_ID);

		$this->assertTrue($this->instance->isMarkedAsCreated(self::KEY_ID));
		$this->assertTrue($this->instance->wasCreatedMeanwhile(self::KEY_ID));
		$this->assertFalse($this->instance->isMarkedAsCreated('another_key'));
	}

	/**
	 * Der Merker einer anderen Anfrage fehlt in den schon gelesenen App-Werten.
	 */
	public function testSeesTheKeyPairOfAnotherRequest() {
		$this->instance->isMarkedAsCreated(self::KEY_ID);
		\OC::$server->getDatabaseConnection()->insertIfNotExist('*PREFIX*appconfig', [
			'appid' => 'encryption', 'configkey' => 'created.' . self::KEY_ID, 'configvalue' => '1'
		], ['appid', 'configkey']);

		$this->assertFalse($this->instance->isMarkedAsCreated(self::KEY_ID));
		$this->assertTrue($this->instance->wasCreatedMeanwhile(self::KEY_ID));
	}
}
