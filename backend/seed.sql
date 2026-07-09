INSERT IGNORE INTO users
    (name, email, password_hash, role)
VALUES
    ('Security Administrator', 'admin@sentinelx.local', 'scrypt:32768:8:1$fOnjmjNOz945yyCe$230ed8e1be8f30ec799ac9a1f39a97b8ab23b0ea5105f0827daee10884f5e00f31b3a3da6ec789ab84bf486a6d77f0932b8fd809fddfa0c0fe41b28b18b533af', 'Admin');

INSERT INTO traffic_logs
    (source_ip, destination_ip, protocol, port, packet_size, request_count, payload_signature)
VALUES
    ('192.168.1.24', '10.0.0.5', 'TCP', 22, 1500, 320, 'ssh brute force attempt'),
    ('172.16.4.20', '10.0.0.8', 'TCP', 3306, 1200, 90, 'union select login bypass'),
    ('192.168.1.77', '10.0.0.12', 'UDP', 53, 512, 40, 'standard dns query');

INSERT INTO alerts
    (traffic_log_id, source_ip, destination_ip, attack_type, severity, score, description)
VALUES
    (1, '192.168.1.24', '10.0.0.5', 'Brute Force', 'Critical', 95, 'high request volume, large packet size, high-risk destination port 22, matched signature: brute force'),
    (2, '172.16.4.20', '10.0.0.8', 'SQL Injection', 'High', 60, 'high-risk destination port 3306, matched signature: union select');

INSERT IGNORE INTO threat_blocklist
    (ip_address, reason, severity, created_by)
VALUES
    ('203.0.113.44', 'Known repeated brute-force source in lab dataset', 'Critical', 1),
    ('198.51.100.18', 'Suspicious scanning activity', 'High', 1);

INSERT IGNORE INTO system_settings
    (setting_key, setting_value)
VALUES
    ('retention_days', '90'),
    ('critical_alert_email', 'soc-team@sentinelx.local'),
    ('auto_block_threshold', '85');
