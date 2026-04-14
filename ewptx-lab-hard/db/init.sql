CREATE DATABASE IF NOT EXISTS darknet_market;
USE darknet_market;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(200),
    role VARCHAR(30) DEFAULT 'buyer',
    totp_secret VARCHAR(64),
    oauth_provider VARCHAR(50),
    oauth_token TEXT,
    wallet_balance DECIMAL(12,2) DEFAULT 0.00,
    api_token VARCHAR(128),
    reset_token VARCHAR(128),
    reset_expiry DATETIME,
    is_verified TINYINT DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE products (
    id INT AUTO_INCREMENT PRIMARY KEY,
    seller_id INT,
    name VARCHAR(200) NOT NULL,
    description TEXT,
    price DECIMAL(12,2),
    category VARCHAR(100),
    stock INT DEFAULT 0,
    hidden TINYINT DEFAULT 0,
    metadata_json TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (seller_id) REFERENCES users(id)
);

CREATE TABLE orders (
    id INT AUTO_INCREMENT PRIMARY KEY,
    buyer_id INT,
    product_id INT,
    quantity INT DEFAULT 1,
    total_price DECIMAL(12,2),
    status VARCHAR(50) DEFAULT 'pending',
    shipping_info TEXT,
    payment_ref VARCHAR(100),
    notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (buyer_id) REFERENCES users(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE tickets (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    subject VARCHAR(300),
    body TEXT,
    status VARCHAR(30) DEFAULT 'open',
    priority VARCHAR(20) DEFAULT 'normal',
    assigned_to INT,
    attachment_path TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE api_keys (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    key_value VARCHAR(128) NOT NULL,
    scope VARCHAR(200) DEFAULT 'read',
    rate_limit INT DEFAULT 100,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE audit_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    action VARCHAR(100),
    resource VARCHAR(200),
    ip_address VARCHAR(45),
    user_agent TEXT,
    details TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE secrets (
    id INT AUTO_INCREMENT PRIMARY KEY,
    key_name VARCHAR(100) UNIQUE,
    key_value TEXT,
    environment VARCHAR(50)
);

CREATE TABLE password_vault (
    id INT AUTO_INCREMENT PRIMARY KEY,
    service_name VARCHAR(200),
    username VARCHAR(200),
    encrypted_password TEXT,
    notes TEXT
);

-- bcrypt hash of 'admin2024!' = $2b$12$LJ3m4ys3Gz5oG5Rq.QVNOO3IYxvHZw8F7v4qP5Nz1Y2aY5Xh1K6u (simulated)
INSERT INTO users (username, password_hash, email, role, wallet_balance, api_token, totp_secret, is_verified) VALUES
('darkadmin', '$2b$12$LJ3m4ys3Gz5oG5Rq.QVNOO3IYxvHZw8F7v4qP5Nz1Y2aY5Xh1K6u', 'admin@darknet-market.internal', 'admin', 999999.99, 'dkat_a1b2c3d4e5f6789012345678901234567890abcdef', 'JBSWY3DPEHPK3PXP', 1),
('vendor_x', '$2b$12$9Kx8QmB6jv7YHNrLZCe.BOWvPp0qM9FG.5TnKpA1F8Bc3v2dZ4W5i', 'vendorx@darknet-market.internal', 'vendor', 15420.50, 'dkat_vendor_x_98765432109876543210fedcba987654', NULL, 1),
('buyer_bob', '$2b$12$HKL.z5o8P3cQe0Wv4Y9Rx.8kF7nGhJ1D6mA3bS5tE9uI2wO4yQ6r0', 'bob@protonmail.com', 'buyer', 250.00, 'dkat_buyer_bob_abcdef1234567890abcdef1234567890', NULL, 1),
('crypto_dealer', '$2b$12$xNm3Yp7Qr5Ws1Av8Bt6Cu.4dE9fG2hI3jK5lM7nO0pQ8rS1tU6vW', 'dealer@darknet-market.internal', 'vendor', 88100.00, 'dkat_dealer_fedcba0987654321fedcba0987654321fe', 'GEZDGNBVGY3TQOJQ', 1),
('newuser', '$2b$12$placeholder_hash_for_newuser_testing_purposes_only_not_real', 'new@test.com', 'buyer', 0.00, NULL, NULL, 0),
('svc_internal', '$2b$12$internal_service_account_hash_not_for_login_purposes_only', 'svc@internal', 'service', 0.00, 'dkat_svc_MASTER_KEY_internal_do_not_expose_99', NULL, 1);

INSERT INTO products (seller_id, name, description, price, category, stock, hidden, metadata_json) VALUES
(2, 'VPN Zero-Day Exploit', 'Remote code execution in major VPN appliance. Unpatched as of Q1 2024.', 25000.00, 'exploits', 1, 0, '{"cve": "CVE-2024-XXXX", "affected": "FortiGate 7.x", "type": "RCE"}'),
(2, 'Corporate Database Dump', 'Fortune 500 employee records - 2.3M entries', 5000.00, 'data', 1, 0, '{"records": 2300000, "fields": ["name","email","ssn","dob"]}'),
(4, 'Ransomware-as-a-Service Kit', 'Full ransomware deployment toolkit with C2 panel', 15000.00, 'malware', 5, 0, '{"encryption": "AES-256+RSA-4096", "os": ["windows","linux"]}'),
(4, 'Premium Botnet Access', '50K node botnet - DDoS capable', 8000.00, 'services', 1, 0, '{"nodes": 50000, "bandwidth": "500Gbps"}'),
(2, 'HIDDEN: Admin Panel Backdoor', 'Internal testing product - contains admin credentials', 0.01, 'internal', 1, 1, '{"flag": "FLAG{h1dd3n_pr0duct_4cc3ss}", "admin_pass": "admin2024!"}'),
(4, 'Steganography Toolkit Pro', 'Advanced data hiding in images and audio files', 1200.00, 'tools', 10, 0, '{"formats": ["png","jpg","wav","mp3"]}');

INSERT INTO orders (buyer_id, product_id, quantity, total_price, status, shipping_info, payment_ref) VALUES
(3, 6, 1, 1200.00, 'completed', '{"method": "dead_drop", "location": "encrypted"}', 'BTC:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'),
(3, 1, 1, 25000.00, 'pending', '{"method": "pgp_encrypted_delivery"}', 'XMR:44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A');

INSERT INTO tickets (user_id, subject, body, status, priority) VALUES
(3, 'Order #1 not received', 'I paid 25000 for the VPN exploit but havent received delivery instructions.', 'open', 'high'),
(5, 'Account verification pending', 'Please verify my account so I can make purchases.', 'open', 'normal');

INSERT INTO secrets (key_name, key_value, environment) VALUES
('jwt_rsa_private', '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA2a2rwplBQLp8hJOQOp3FPYk8K0j5Mp3VjnPNJwVMsX5CQMSG\nysfDxFSMef8WBCa0P7OaB3MFRC+eMPG1oHGPMQK5I7sY+qoFNKxvRz1Yp8Dv+qkF\nc0Z+7RAZ0fCc9kQe1PITM+eOT1H3XR0IJi1V2xB7MzVJU0JmKyQ+RHHKO5CfmJJD\nEKLPnM1mF2rJwP0VJahISh7f4+F7WYTEDPkOHCNSNpYlxEE0IsdexjflAk+YlHbU\neFWPz1VN3RayZG2BJIM54M+YCl0NThavqj6e+fWMZY3D84P3HH2RTSYFMd2J3HEW\nhEj1p6A5O4AIbHkSZQEb2dR7BnlVkVOBMGvuBQIDAQABAoIBAA28N5SSMvKgJERa\np3IvVoHC18q1CJ3JdAfMH0KBRzwSBL5wSVPKSAKj0BZZRQQ3DnkYN2M/jBT/9fJ\nXZLB3sMx1RM69PW3FW8L2UZnoQYBj1Qv/paw1GeE01iJ+Kpwqz1O/5Gy1H+3V0HA\n-----END RSA PRIVATE KEY-----', 'production'),
('jwt_rsa_public', '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2a2rwplBQLp8hJOQOp3F\nPYk8K0j5Mp3VjnPNJwVMsX5CQMSGysfDxFSMef8WBCa0P7OaB3MFRC+eMPG1oHGP\nMQK5I7sY+qoFNKxvRz1Yp8Dv+qkFc0Z+7RAZ0fCc9kQe1PITM+eOT1H3XR0IJi1V\n2xB7MzVJU0JmKyQ+RHHKO5CfmJJDEKLPnM1mF2rJwP0VJahISh7f4+F7WYTEDPkO\nHCNSNpYlxEE0IsdexjflAk+YlHbUeFWPz1VN3RayZG2BJIM54M+YCl0NThavqj6e\n+fWMZY3D84P3HH2RTSYFMd2J3HEWhEj1p6A5O4AIbHkSZQEb2dR7BnlVkVOBMGvu\nBQIDAQAB\n-----END PUBLIC KEY-----', 'production'),
('hmac_secret', 'darknet_hmac_s3cr3t_2024_pr0d', 'production'),
('mongodb_uri', 'mongodb://mongo:27017/darknet_sessions', 'production'),
('internal_gateway_key', 'igk_7f8e9d0c1b2a3948576f0e1d2c3b4a59', 'internal'),
('flag_vault', 'FLAG{s3cr3ts_v4ult_d33p_4cc3ss}', 'production'),
('encryption_master_key', 'emk_AESGCM256_deadbeefcafebabe1337', 'production');

INSERT INTO password_vault (service_name, username, encrypted_password, notes) VALUES
('AWS Console', 'deploy-bot@ecorp', 'AES256:a1b2c3d4e5:enc_AKIAIOSFODNN7EXAMPLE', 'Production AWS - us-east-1'),
('GitLab CI', 'ci-runner', 'AES256:f6g7h8i9j0:enc_glpat-xxxxxxxxxxxxxxxxxxxx', 'Deploy tokens for prod'),
('Internal Vault', 'vault-admin', 'AES256:k1l2m3n4o5:enc_hvs.supersecrettoken123', 'HashiCorp Vault root token'),
('Database Master', 'dba', 'AES256:p6q7r8s9t0:enc_FLAG{p4ssw0rd_v4ult_br34ch}', 'MySQL master credentials');

INSERT INTO api_keys (user_id, key_value, scope, rate_limit) VALUES
(1, 'dkak_admin_full_access_key_0x1337deadbeef', 'read,write,admin,delete', 10000),
(2, 'dkak_vendor_x_product_mgmt_key_0xfeedface', 'read,write', 500),
(6, 'dkak_svc_internal_unlimited_0xbaadf00dcafe', 'read,write,admin,internal', 999999);
