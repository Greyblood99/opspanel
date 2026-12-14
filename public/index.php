<?php

session_start();

$action =
$_GET['action']
?? 'login';

$routes = [
'login',
'dashboard',
'logout',
'admin',
'createUser',
'users'
];

if(
!in_array(
$action,
$routes
)
){
	die(
	'Route interdite'
	);
}

require
__DIR__.'/../app/controllers/'.$action.
'.php';
