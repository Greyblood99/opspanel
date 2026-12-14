<?php

require_once __DIR__.'/../services/Audit.php';

if(isset($_SESSION['user']))
{
    Audit::log(
        $_SESSION['user']['id'],
        'DECONNEXION'
    );
}

session_destroy();

header('Location:index.php?action=login');

exit;
