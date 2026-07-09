CREATE TABLE IF NOT EXISTS alert_notes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    alert_id INT NOT NULL,
    user_id INT NOT NULL,
    note TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_note_alert
        FOREIGN KEY (alert_id) REFERENCES alerts(id)
        ON DELETE CASCADE,
    CONSTRAINT fk_note_user
        FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS threat_blocklist (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ip_address VARCHAR(45) NOT NULL UNIQUE,
    reason VARCHAR(255) NOT NULL,
    severity ENUM('Medium', 'High', 'Critical') DEFAULT 'High',
    created_by INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_blocklist_user
        FOREIGN KEY (created_by) REFERENCES users(id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS system_settings (
    id INT AUTO_INCREMENT PRIMARY KEY,
    setting_key VARCHAR(80) NOT NULL UNIQUE,
    setting_value VARCHAR(255) NOT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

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
