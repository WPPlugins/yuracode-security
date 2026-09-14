<?php

namespace YuraCodeSecurity\Core;

class DisableAppPasswords {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['disable_app_passwords'])) {
			return;
		}

		add_filter('wp_is_application_passwords_available', '__return_false');
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'disable_app_passwords' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_api',
				'disable_app_passwords',
				__('Disable application passwords', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.disable_app_passwords',
					'tip' => __(
						'Disables Application Passwords, which let apps bypass your normal login and any two-factor protection. On by default; turn off only if a plugin or app requires them.',
						'yuracode-security',
					),
				),
			),
		);
	}
}
