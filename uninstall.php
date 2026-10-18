<?php

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

require_once dirname( __FILE__ ) . '/src/Autoloader.php';

\YuraCodeSecurity\Autoloader::register();

// The .htaccess block and its backups are one per network on multisite:
// remove them once, from the managing (main) site. HtaccessManager skips
// the removal when uninstall runs on a subsite.
\YuraCodeSecurity\Firewall\HtaccessManager::remove();
\YuraCodeSecurity\Firewall\HtaccessManager::cleanup_backups();

global $wpdb;

// Settings and transients live per site, so sweep every site of the
// network; on a single-site install this is one plain pass.
$site_ids = is_multisite() ? get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) : array( null );

foreach ( $site_ids as $site_id ) {
	if ( null !== $site_id ) {
		switch_to_blog( (int) $site_id );
	}

	delete_option( 'yuracode-security_settings' );

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- clearing transients by prefix has no WP API; standard uninstall pattern.
	$wpdb->query(
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
			'_transient_yuracode-security_%',
			'_transient_timeout_yuracode-security_%'
		)
	);

	if ( null !== $site_id ) {
		restore_current_blog();
	}
}
