<?php

class Groups
{
    private const REGISTRE = '/etc/opspanel/groups.allowed';

    // Liste des groupes gérés par OpsPanel (lecture seule : le registre appartient à root)
    public static function liste(): array
    {
        $lignes = @file(self::REGISTRE, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lignes === false) {
            return [];
        }
        $groupes = [];
        foreach ($lignes as $ligne) {
            if (preg_match('/\A[a-z][a-z0-9_-]{2,31}\z/', $ligne)) {
                $groupes[] = $ligne;
            }
        }
        sort($groupes);
        return $groupes;
    }
}
