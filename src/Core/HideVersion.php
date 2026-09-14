<?php

namespace YuraCodeSecurity\Core;

class HideVersion {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['hide_version'])) {
			return;
		}

		add_filter('the_generator', '__return_empty_string');
		remove_action('wp_head', 'wp_generator');
		remove_action('wp_head', 'wp_shortlink_wp_head');
		remove_action('wp_head', 'rest_output_link_wp_head');
		add_filter('style_loader_src', array(self::class, 'strip_asset_version'));
		add_filter('script_loader_src', array(self::class, 'strip_asset_version'));
	}

	public static function strip_asset_version($src) {
		return remove_query_arg('ver', $src);
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'hide_version' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_core',
				'hide_version',
				__('Hide WordPress version', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.hide_version',
					'tip' => __(
						"Removes the WordPress version from the HTML source and asset URLs, so attackers can't target known vulnerabilities. On by default.",
						'yuracode-security',
					),
				),
			),
		);
	}
}
