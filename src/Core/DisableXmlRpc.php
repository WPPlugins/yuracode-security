<?php

namespace YuraCodeSecurity\Core;

use YuraCodeSecurity\Helper\Headers;

class DisableXmlRpc {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['disable_xmlrpc'])) {
			return;
		}

		add_filter('xmlrpc_enabled', '__return_false');
		add_filter('wp_headers', array(Headers::class, 'remove_pingback'));
		remove_action('wp_head', 'rsd_link');
		remove_action('wp_head', 'wlwmanifest_link');
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'disable_xmlrpc' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_core',
				'disable_xmlrpc',
				__('Disable XML-RPC', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.disable_xmlrpc',
					'tip' => __(
						'Turns off XML-RPC, which handles pingbacks and remote publishing and is a common attack target. On by default; keep it on unless you use the WordPress mobile app or an XML-RPC client.',
						'yuracode-security',
					),
				),
			),
		);
	}
}
