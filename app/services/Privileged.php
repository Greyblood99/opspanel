<?php

class Privileged
{
    // Liste blanche des actions : nom => chemin du script (RG02)
    private const ACTIONS = [
        'create_user' => '/opt/opspanel/create_user.sh',
        'create_group' => '/opt/opspanel/create_group.sh',
        'add_to_group' => '/opt/opspanel/add_to_group.sh',
        'delete_user' => '/opt/opspanel/delete_user.sh',
        'reset_password' => '/opt/opspanel/reset_password.sh',
        'set_primary_group' => '/opt/opspanel/set_primary_group.sh',
        'kill_process' => '/opt/opspanel/kill_process.sh',
        'auth_linux' => '/opt/opspanel/auth_linux.sh',
        'fs_action' => '/opt/opspanel/fs_action.sh',
        'exec_user' => '/opt/opspanel/exec_user.sh',
    ];


    /**
     * Lance un script d'encadrement via sudo, sans shell.
     * Les arguments sont passés en tableau, le secret par stdin (RG04).
     */
    public static function run(string $action, array $args, string $stdin = '', int $timeout = 15): array
    {
        if (!isset(self::ACTIONS[$action])) {
            return ['code' => 99, 'stdout' => '', 'stderr' => 'ACTION_INCONNUE'];
        }

        $cmd = array_merge(['/usr/bin/sudo', '-n', self::ACTIONS[$action]], array_map('strval', $args));

        $proc = proc_open(
            $cmd,
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            null,
            ['PATH' => '/usr/sbin:/usr/bin:/sbin:/bin']
        );
        if (!is_resource($proc)) {
            return ['code' => 98, 'stdout' => '', 'stderr' => 'LANCEMENT_IMPOSSIBLE'];
        }

        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);

        $out = '';
        $err = '';
        $exitCode = -1;
        $start = time();
        while (true) {
            $out .= (string) stream_get_contents($pipes[1]);
            $err .= (string) stream_get_contents($pipes[2]);
            $status = proc_get_status($proc);
            if (!$status['running']) {
                $exitCode = $status['exitcode'];
                break;
            }
            if (time() - $start > $timeout) {
                proc_terminate($proc, 9);
                fclose($pipes[1]);
                fclose($pipes[2]);
                proc_close($proc);
                return ['code' => 97, 'stdout' => '', 'stderr' => 'TIMEOUT'];
            }
            usleep(50000);
        }
        $out .= (string) stream_get_contents($pipes[1]);
        $err .= (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($proc);

        return ['code' => (int) $exitCode, 'stdout' => trim($out), 'stderr' => trim($err)];
    }
}
