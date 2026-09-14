<?php

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

require_once dirname( __FILE__ ) . '/src/Autoloader.php';

\YuraCodeSecurity\Autoloader::register();

\YuraCodeSecurity\Firewall\HtaccessManager::remove();

\YuraCodeSecurity\Firewall\HtaccessManager::cleanup_backups();

delete_option( 'yuracode-security_settings' );

global $wpdb;

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- clearing transients by prefix has no WP API; standard uninstall pattern.
$wpdb->query(
	$wpdb->prepare(
		"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
		'_transient_yuracode-security_%',
		'_transient_timeout_yuracode-security_%'
	)
);
