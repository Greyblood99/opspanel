-- Compte applicatif : remplacer CHANGER_MOI par un mot de passe généré à l'installation
CREATE USER 'opspanel'@'localhost' IDENTIFIED BY 'CHANGER_MOI';
GRANT SELECT, INSERT, UPDATE ON opspanel.users TO 'opspanel'@'localhost';
GRANT SELECT ON opspanel.roles TO 'opspanel'@'localhost';
GRANT SELECT, INSERT ON opspanel.audit_logs TO 'opspanel'@'localhost';
