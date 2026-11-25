<?php

require_once __DIR__.'/../../config/database.php';

class User
{
	public static function findByLogin($login)
	{
		$pdo = Database::getConnection();

		$sql = "
		SELECT *
		FROM users
		WHERE login = ?
		";

		$stmt = $pdo->prepare($sql);

		$stmt->execute([$login]);

		return $stmt->fetch(PDO::FETCH_ASSOC);
	}
}
