CREATE DATABASE IF NOT EXISTS ewptx_lab;
USE ewptx_lab;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL,
    password VARCHAR(255) NOT NULL,
    email VARCHAR(150),
    role VARCHAR(30) DEFAULT 'user',
    bio TEXT,
    api_key VARCHAR(64),
    otp_secret VARCHAR(32),
    is_active TINYINT DEFAULT 1
);

CREATE TABLE products (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    description TEXT,
    price DECIMAL(10,2),
    category VARCHAR(100),
    internal_notes TEXT
);

CREATE TABLE comments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    product_id INT,
    content TEXT,
    author_name VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE orders (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    product_id INT,
    quantity INT DEFAULT 1,
    status VARCHAR(50) DEFAULT 'pending',
    shipping_address TEXT,
    notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE audit_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    action VARCHAR(100),
    details TEXT,
    ip_address VARCHAR(45),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE secrets (
    id INT AUTO_INCREMENT PRIMARY KEY,
    key_name VARCHAR(100),
    key_value TEXT,
    environment VARCHAR(50)
);

INSERT INTO users (username, password, email, role, bio, api_key) VALUES
('admin', 'sup3rs3cr3tP@ss!', 'admin@ecorp-shop.com', 'admin', 'System Administrator - Full access to all resources', 'ak_admin_7f3d9a2b1c4e5f6789abcdef01234567'),
('john.doe', 'password123', 'john@ecorp-shop.com', 'user', 'Regular customer', 'ak_user_1a2b3c4d5e6f7890abcdef1234567890'),
('jane.smith', 'letmein2024', 'jane@ecorp-shop.com', 'editor', 'Content editor and product manager', 'ak_editor_9f8e7d6c5b4a3210fedcba9876543210'),
('dev.ops', 'devops_temp_123', 'devops@ecorp-shop.com', 'admin', 'DevOps engineer - handles deployments', 'ak_dev_deadbeefcafebabe1337c0de00000000'),
('guest', 'guest', 'guest@ecorp-shop.com', 'guest', 'Guest account with limited access', NULL);

INSERT INTO products (name, description, price, category, internal_notes) VALUES
('Enterprise Security Scanner', 'Advanced vulnerability scanning platform for enterprise networks', 2999.99, 'tools', 'License key: SCAN-XXXX-PROD-2024'),
('Web Pentesting Handbook v4', 'Comprehensive guide to web application security testing', 79.99, 'books', NULL),
('Cloud Security Audit Toolkit', 'Automated cloud infrastructure security assessment', 1499.99, 'tools', 'AWS credentials stored in /opt/config/aws.json'),
('Red Team Operations Course', 'Advanced adversary simulation training', 499.99, 'training', NULL),
('Internal Lab Access Token', 'Access to premium internal testing labs', 199.99, 'access', 'FLAG{sql1_pr0duct_d4t4_l34k}'),
('Threat Intelligence Feed', 'Real-time threat intelligence data subscription', 999.99, 'services', NULL);

INSERT INTO comments (user_id, product_id, content, author_name) VALUES
(2, 1, 'Great scanner, found multiple critical vulns in our infrastructure!', 'john.doe'),
(3, 2, 'Essential reading for any aspiring pentester.', 'jane.smith'),
(2, 4, 'The red team course was excellent, highly recommend.', 'john.doe');

INSERT INTO orders (user_id, product_id, quantity, status, shipping_address, notes) VALUES
(2, 2, 1, 'shipped', '123 Main St, Anytown, USA', 'Gift wrap requested'),
(3, 1, 1, 'processing', '456 Oak Ave, Somewhere, USA', 'Corporate purchase - invoice needed'),
(2, 4, 1, 'completed', '123 Main St, Anytown, USA', NULL);

INSERT INTO secrets (key_name, key_value, environment) VALUES
('jwt_secret', 'ewptx_weak_secret_2024', 'production'),
('db_backup_key', 'FLAG{s3cr3ts_1n_d4t4b4s3}', 'production'),
('api_master_key', 'mk_0xdeadbeef1337cafe', 'production'),
('internal_service_token', 'ist_supersecrettoken123', 'internal');
