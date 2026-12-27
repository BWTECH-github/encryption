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

namespace OCA\Encryption;

use OCP\IConfig;
use OCP\IDBConnection;
use OCP\Lock\ILockingProvider;
use OCP\Lock\LockedException;

/**
 * Sorgt dafür, dass jedes Schlüsselpaar genau einmal entsteht.
 *
 * Wird die Verschlüsselung im laufenden Betrieb eingeschaltet, stellen viele Anfragen gleichzeitig fest, dass der
 * Hauptschlüssel noch fehlt. Legt jede einen eigenen an, passt am Ende der öffentliche Schlüssel der einen nicht zum
 * privaten der anderen, und was bis dahin gespeichert wurde, lässt sich nie wieder öffnen.
 */
class KeyPairGuard {
	/** Vorsilbe der App-Werte, die sich merken, welche Schlüsselpaare es gibt */
	private const CREATED = 'created.';

	/** Abstand zwischen zwei Versuchen, die Sperre zu bekommen (Millisekunden) */
	private const PAUSE = 50;

	/**
	 * @param int $patience so lange wartet eine Anfrage, während eine andere das Schlüsselpaar erzeugt (Millisekunden)
	 */
	public function __construct(
		private readonly ILockingProvider $lockingProvider,
		private readonly IConfig $config,
		private readonly IDBConnection $connection,
		private readonly int $patience = 20000
	) {
	}

	/**
	 * Führt $action aus, während keine andere Anfrage dasselbe tut.
	 *
	 * @throws LockedException wenn die andere Anfrage nicht fertig wird
	 */
	public function runExclusively(string $name, callable $action): mixed {
		$path = 'encryption-key-pair/' . \md5($name);
		$patience = $this->patience;
		while (true) {
			try {
				$this->lockingProvider->acquireLock($path, ILockingProvider::LOCK_EXCLUSIVE);
				break;
			} catch (LockedException $e) {
				if ($patience <= 0) {
					throw $e;
				}
				\usleep(self::PAUSE * 1000);
				$patience -= self::PAUSE;
			}
		}
		try {
			return $action();
		} finally {
			$this->lockingProvider->releaseLock($path, ILockingProvider::LOCK_EXCLUSIVE);
		}
	}

	public function markAsCreated(string $keyId): void {
		if (!$this->isMarkedAsCreated($keyId)) {
			$this->config->setAppValue('encryption', self::CREATED . $keyId, '1');
		}
	}

	public function isMarkedAsCreated(string $keyId): bool {
		return $this->config->getAppValue('encryption', self::CREATED . $keyId, '') === '1';
	}

	/**
	 * Wie isMarkedAsCreated(), aber mit dem Stand der Datenbank von jetzt. Die App-Werte liest jede Anfrage nur einmal am
	 * Anfang, was eine andere Anfrage oder ein anderer Webserver seitdem angelegt hat, fehlt darin.
	 */
	public function wasCreatedMeanwhile(string $keyId): bool {
		$query = $this->connection->getQueryBuilder();
		$result = $query->select('configvalue')
			->from('appconfig')
			->where($query->expr()->eq('appid', $query->createNamedParameter('encryption')))
			->andWhere($query->expr()->eq('configkey', $query->createNamedParameter(self::CREATED . $keyId)))
			->execute();
		$value = $result->fetchOne();
		$result->free();
		return (string)$value === '1';
	}
}
