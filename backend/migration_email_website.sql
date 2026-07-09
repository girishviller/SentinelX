CREATE TABLE IF NOT EXISTS email_scans (
    id INT AUTO_INCREMENT PRIMARY KEY,
    subject VARCHAR(255),
    sender VARCHAR(255),
    body TEXT,
    classification ENUM('Spam', 'Not Spam') NOT NULL,
    score INT NOT NULL,
    severity ENUM('Low', 'Medium', 'High', 'Critical') NOT NULL,
    signals TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS website_scans (
    id INT AUTO_INCREMENT PRIMARY KEY,
    url VARCHAR(500) NOT NULL,
    expected_domain VARCHAR(255),
    detected_domain VARCHAR(255),
    classification ENUM('Original/Likely Safe', 'Fake/Suspicious') NOT NULL,
    score INT NOT NULL,
    severity ENUM('Low', 'Medium', 'High', 'Critical') NOT NULL,
    signals TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
