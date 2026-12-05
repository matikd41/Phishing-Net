CREATE DATABASE IF NOT EXISTS `phishing_net`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `phishing_net`;

CREATE TABLE IF NOT EXISTS `user_accounts` (
  `AccountId` int(11) NOT NULL AUTO_INCREMENT,
  `Email` varchar(255) NOT NULL,
  `FirstName` varchar(100) NOT NULL,
  `LastName` varchar(100) NOT NULL,
  `PasswordHash` varchar(255) NOT NULL,
  PRIMARY KEY (`AccountId`),
  UNIQUE KEY `uq_user_accounts_email` (`Email`)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `scan_log` (
  `Id` int(11) NOT NULL AUTO_INCREMENT,
  `AccountId` int(11) DEFAULT NULL,
  `EmailAddress` varchar(255) NOT NULL,
  `Subject` text DEFAULT NULL,
  `EmailContent` text DEFAULT NULL,
  `AttachedLink` text DEFAULT NULL,
  `AttachedFile` text DEFAULT NULL,
  `URLScanResults` mediumtext DEFAULT NULL,
  `RiskScore` decimal(5,2) DEFAULT NULL,
  `PhishingAIVerdict` varchar(20) DEFAULT NULL,
  `PhishingAIScore` tinyint(3) unsigned DEFAULT NULL,
  `ExecutedAt` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`Id`),
  KEY `fk_scan_log_account` (`AccountId`),
  CONSTRAINT `fk_scan_log_account`
    FOREIGN KEY (`AccountId`)
    REFERENCES `user_accounts` (`AccountId`)
    ON UPDATE CASCADE
    ON DELETE SET NULL
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;
