<?php

if(!isset($_SESSION['user']))
{
	header('Location:index.php?action=login');
	exit;
}

echo "<h1>Bienvenue ".$_SESSION['user']['login']."</h1>";

echo "<p>Dashboard OpsPanel</p>";
