<!DOCTYPE html>
<html>
<head>
	<title>OpsPanel</title>
</head>
<body>

<h1>Connexion OpsPanel</h1>

<?php if(isset($error)): ?>
<p><?= $error ?></p>
<?php endif; ?>

<form method="POST">

<input
type="text"
name="login"
placeholder="Login">

<br><br>

<input
type="password"
name="password"
placeholder="Mot de passe">

<br><br>

<button>
Connexion
</button>

</form>

</body>
</html>
