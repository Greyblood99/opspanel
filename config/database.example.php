<?php

class Database
{
	private static $pdo = null;

	public static function getConnection()
	{
		if(self::$pdo === null)
		{
			self::$pdo = new PDO(

				"mysql:host=localhost;dbname=opspanel;charset=utf8",
				"opspanel",
				"CHANGE_ME"
			);
			self::$pdo->setAttribute(
				PDO::ATTR_ERRMODE,
				PDO::ERRMODE_EXCEPTION
			);
		}

		return self::$pdo;
	}
}
