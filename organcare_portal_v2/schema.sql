CREATE DATABASE IF NOT EXISTS organcare_db;
USE organcare_db;

-- 1. Users Table (Supports individual user registration, hashed passwords, DB-backed roles)
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('patient', 'admin', 'hospital') NOT NULL DEFAULT 'patient',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 2. Organ Requests Table (Scoped by owner_user_id, supports encrypted medical_history)
CREATE TABLE IF NOT EXISTS organ_requests (
    id INT AUTO_INCREMENT PRIMARY KEY,
    owner_user_id INT NULL,
    patient_name VARCHAR(100) NOT NULL,
    organ VARCHAR(50) NOT NULL,
    blood_group VARCHAR(10) NOT NULL,
    medical_history TEXT NOT NULL,
    report_filename VARCHAR(255) DEFAULT NULL,
    priority ENUM('NORMAL', 'HIGH', 'EMERGENCY') DEFAULT 'NORMAL',
    doctor_verified BOOLEAN DEFAULT FALSE,
    doctor_notes TEXT DEFAULT NULL,
    govt_status ENUM('PENDING_DOCTOR', 'PENDING_GOVT', 'APPROVED_GOVT') DEFAULT 'PENDING_DOCTOR',
    cert_no VARCHAR(100) DEFAULT '',
    status VARCHAR(50) DEFAULT 'PENDING_DOCTOR',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE SET NULL
);

-- 3. Hospital Organ Inventory Table (Module 3)
CREATE TABLE IF NOT EXISTS organ_inventory (
    id VARCHAR(20) PRIMARY KEY,
    organ VARCHAR(50) NOT NULL,
    blood_group VARCHAR(10) NOT NULL,
    hospital_name VARCHAR(150) NOT NULL,
    donor_source VARCHAR(150) NOT NULL,
    available BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 4. Security Audit Logs Table (Login + PHI access events, append-only)
CREATE TABLE IF NOT EXISTS audit_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    attempted_user VARCHAR(100) NOT NULL,
    module_targeted VARCHAR(50) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    status VARCHAR(150) NOT NULL
);

-- Seed Initial Organ Requests
INSERT INTO organ_requests (id, patient_name, organ, blood_group, medical_history, priority, doctor_verified, govt_status, cert_no, status)
VALUES
(1001, 'Rahul Sharma', 'Kidney', 'O+', 'End-stage renal disease', 'EMERGENCY', TRUE, 'APPROVED_GOVT', 'GOVT-AUTH-2026-9812', 'APPROVED_GOVT'),
(1002, 'Priya Patel', 'Heart', 'A+', 'Dilated cardiomyopathy', 'HIGH', TRUE, 'PENDING_GOVT', '', 'PENDING_GOVT')
ON DUPLICATE KEY UPDATE id=id;

-- Seed Initial Inventory
INSERT INTO organ_inventory (id, organ, blood_group, hospital_name, donor_source, available)
VALUES
('ORG-501', 'Kidney', 'O+', 'Central Specialty Hospital', 'Cadaver Donor #102', TRUE),
('ORG-502', 'Cornea', 'B+', 'City General Hospital', 'Donor #204', TRUE)
ON DUPLICATE KEY UPDATE id=id;
