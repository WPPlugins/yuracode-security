<?php

namespace YuraCodeSecurity\Core;

use WP_Error;

class RestrictRest {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['restrict_rest'])) {
			return;
		}

		add_filter('rest_authentication_errors', array(self::class, 'restrict_rest'));
	}

	public static function restrict_rest($result) {
		if (!is_user_logged_in() && empty($result)) {
			return new WP_Error('rest_forbidden', __('REST API access is restricted.', 'yuracode-security'), array(
				'status' => 401,
			));
		}

		return $result;
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'restrict_rest' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_api',
				'restrict_rest',
				__('Restrict REST API to logged-in users', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.restrict_rest',
					'tip' => __(
						'Returns a 401 for anonymous REST API (wp-json) requests. On by default; turn it off if you run a headless site or a front end that needs anonymous REST access.',
						'yuracode-security',
					),
				),
			),
		);
	}
}
