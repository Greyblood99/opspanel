<?php

session_start();

$action =
$GET['action']
?? 'login';

$routes = [
'login',
'dashboard'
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
