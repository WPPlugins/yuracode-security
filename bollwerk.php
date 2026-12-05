<?php
/**
 * Plugin Name:       Bollwerk
 * Plugin URI:        https://bollwerk.yuraco.de/
 * Description:       Lightweight hardening, brute-force login protection, and an Apache .htaccess firewall (8G ruleset) for WordPress.
 * Version:           1.1.3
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

define( 'BOLLWERK_VERSION', '1.1.3' );
define( 'BOLLWERK_FILE', __FILE__ );
define( 'BOLLWERK_DIR', plugin_dir_path( __FILE__ ) );
define( 'BOLLWERK_URL', plugin_dir_url( __FILE__ ) );

require_once BOLLWERK_DIR . 'src/Autoloader.php';

\Bollwerk\Autoloader::register();

register_activation_hook( __FILE__, array( \Bollwerk\Plugin::class, 'activate' ) );
register_deactivation_hook( __FILE__, array( \Bollwerk\Plugin::class, 'deactivate' ) );

add_action( 'plugins_loaded', array( \Bollwerk\Plugin::class, 'init' ) );
