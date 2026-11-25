<?php

require_once __DIR__.'/../models/User.php';

if(
   isset($_SERVER['REQUEST_METHOD'])
&&
   $_SERVER['REQUEST_METHOD'] === 'POST')
{
	$login = $_POST['login'];
	$password = $_POST['password'];

	$user = User::findByLogin($login);

	if( $user  && password_verify(
		$password,
		$user['password_hash'])
	)
	{
		$_SESSION['user'] = $user;

		header('Location:index.php?action=dashboard'
		);

		exit;
	}

	$error = "Identifiants incorrects";
}

require __DIR__.'/../views/login.php';
