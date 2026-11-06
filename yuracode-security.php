<?php
/**
 * Plugin Name:       Bollwerk
 * Plugin URI:        https://bollwerk.yuraco.de/
 * Description:       Lightweight hardening, brute-force login protection, and an Apache .htaccess firewall (8G ruleset) for WordPress.
 * Version:           1.0.10
 * Author:            YuraCode
 * Author URI:        https://bollwerk.yuraco.de/
 * License:           GPL-2.0-or-later
 * Text Domain:       yuracode-security
 * Requires at least: 6.0
 * Requires PHP:      8.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'YURACODESECURITY_VERSION', '1.0.10' );
define( 'YURACODESECURITY_FILE', __FILE__ );
define( 'YURACODESECURITY_DIR', plugin_dir_path( __FILE__ ) );
define( 'YURACODESECURITY_URL', plugin_dir_url( __FILE__ ) );

require_once YURACODESECURITY_DIR . 'src/Autoloader.php';

\YuraCodeSecurity\Autoloader::register();

register_activation_hook( __FILE__, array( \YuraCodeSecurity\Plugin::class, 'activate' ) );
register_deactivation_hook( __FILE__, array( \YuraCodeSecurity\Plugin::class, 'deactivate' ) );

add_action( 'plugins_loaded', array( \YuraCodeSecurity\Plugin::class, 'init' ) );
