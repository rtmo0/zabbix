-- Run once as the database owner in the Zabbix schema.
-- Create the dedicated reader first. Replace localhost with the configured client host.
-- Users who may sign in to the portal with an internal password. The portal checks the bcrypt hash
-- itself, so this view is the only place where the reader sees password hashes. A user drops out of
-- it, and loses portal access at once, when any of their groups is disabled (users_status), has the
-- frontend disabled or LDAP-only (gui_access 2, 3), or requires MFA, which the portal does not offer.
DROP VIEW IF EXISTS portal_identity;
CREATE VIEW portal_user AS
SELECT u.userid, u.username, u.passwd, u.roleid, r.type AS role_type
FROM users u
JOIN role r ON r.roleid = u.roleid
WHERE NOT EXISTS (
    SELECT 1 FROM users_groups ug JOIN usrgrp g ON g.usrgrpid = ug.usrgrpid
    WHERE ug.userid = u.userid AND (g.users_status <> 0 OR g.gui_access IN (2, 3) OR g.mfa_status <> 0)
);

-- Role rules the portal uses: page access (ui.*) and remote desktop rights (actions.*).
CREATE VIEW portal_role_rule AS
SELECT roleid, name, value_int FROM role_rule
WHERE name LIKE 'ui.%' OR name LIKE 'actions.%';

CREATE VIEW portal_history_period AS
SELECT value_str FROM settings WHERE name = 'history_period';

GRANT SELECT ON portal_user TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT ON portal_role_rule TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT ON portal_history_period TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (hostid, host, name, status, maintenance_status, flags) ON hosts TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (hostid, hgsetid) ON host_hgset TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (hgsetid, ugsetid, permission) ON permission TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (ugsetid, userid) ON user_ugset TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (hostid, tag, value) ON host_tag TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (hostid, active_available) ON host_rtdata TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (interfaceid, hostid, type, available) ON interface TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (itemid, hostid, name, status, flags, type, value_type, units) ON items TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (itemid, state) ON item_rtdata TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (itemid, name_resolved) ON item_rtname TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (itemid, clock, ns, value) ON history TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (itemid, clock, ns, value) ON history_uint TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (triggerid, itemid) ON functions TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (eventid, objectid, source, object, clock, name, acknowledged, severity, value) ON events TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (eventid, objectid, source, object, clock, name, acknowledged, severity, r_eventid) ON problem TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (eventid) ON event_suppress TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (eventid, r_eventid) ON event_recovery TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (eventid, tag, value) ON event_tag TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (eventid, tag, value) ON problem_tag TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (hostid, groupid) ON hosts_groups TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (userid, usrgrpid) ON users_groups TO 'zabbix_portal_reader'@'localhost';
GRANT SELECT (usrgrpid, groupid, tag, value) ON tag_filter TO 'zabbix_portal_reader'@'localhost';
