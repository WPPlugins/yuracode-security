<?php

namespace YuraCodeSecurity\Core;

class GenericLoginErrors {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['generic_login_errors'])) {
			return;
		}

		add_filter('login_errors', array(self::class, 'generic_login_error'));
	}

	public static function generic_login_error() {
		return __('Login failed. Please check your credentials and try again.', 'yuracode-security');
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'generic_login_errors' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_core',
				'generic_login_errors',
				__('Generic login error messages', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.generic_login_errors',
					'tip' => __(
						"Shows the same generic error for a wrong username or password, so attackers can't tell which one was wrong. On by default.",
						'yuracode-security',
					),
				),
			),
		);
	}
}
