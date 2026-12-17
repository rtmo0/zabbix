-- Run once as the database owner in the Zabbix schema.
-- Create the dedicated reader first. Replace localhost with the configured client host.
CREATE VIEW portal_identity AS
SELECT SHA2(s.sessionid, 256) AS session_digest,
       u.userid, u.username, u.roleid, r.type AS role_type
FROM sessions s
JOIN users u ON u.userid = s.userid
JOIN role r ON r.roleid = u.roleid
WHERE s.status = 0 AND NOT EXISTS (
    SELECT 1 FROM users_groups ug JOIN usrgrp g ON g.usrgrpid = ug.usrgrpid
    WHERE ug.userid = u.userid AND g.users_status <> 0
);

CREATE VIEW portal_history_period AS
SELECT value_str FROM settings WHERE name = 'history_period';

GRANT SELECT ON portal_identity TO 'zabbix_portal_reader'@'localhost';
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
