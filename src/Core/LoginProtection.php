<?php

namespace YuraCodeSecurity\Core;

use WP_Error;
use YuraCodeSecurity\Helper\Ip;
use YuraCodeSecurity\Plugin;

class LoginProtection {
	public static function init(array $settings) {
		$login = isset($settings['login']) ? $settings['login'] : array();

		if (empty($login['limit_attempts'])) {
			return;
		}

		add_filter('authenticate', array(self::class, 'check_lockout'), 1, 3);
		add_action('wp_login_failed', array(self::class, 'record_failure'));
		add_action('wp_login', array(self::class, 'reset_attempts'), 10, 2);
	}

	public static function check_lockout($user, $username, $password) {
		if ($user instanceof WP_Error) {
			return $user;
		}

		$state = self::get_state();

		if (!empty($state['locked_until']) && $state['locked_until'] > time()) {
			$remaining = ceil(($state['locked_until'] - time()) / 60);

			return new WP_Error('too_many_attempts', sprintf(
				/* translators: %d: number of minutes remaining */
				__('Too many failed login attempts. Please try again in %d minutes.', 'yuracode-security'),
				$remaining,
			));
		}

		return $user;
	}

	public static function record_failure($username) {
		$settings = Plugin::settings()['login'];
		$max = max(1, (int) $settings['max_attempts']);
		$minutes = max(1, (int) $settings['lockout_minutes']);

		$state = self::get_state();

		$attempts = isset($state['attempts']) ? (int) $state['attempts'] : 0;
		$attempts++;

		$new_state = array(
			'attempts' => $attempts,
			'locked_until' => 0,
		);

		if ($attempts >= $max) {
			$new_state['locked_until'] = time() + ($minutes * MINUTE_IN_SECONDS);
		}

		set_transient(Ip::key(), $new_state, $minutes * MINUTE_IN_SECONDS);
	}

	public static function reset_attempts() {
		delete_transient(Ip::key());
	}

	private static function get_state() {
		$state = get_transient(Ip::key());

		if (!is_array($state)) {
			return array('attempts' => 0, 'locked_until' => 0);
		}

		return $state;
	}

	public static function defaults() {
		return array(
			'login' => array(
				'limit_attempts' => 1,
				'max_attempts' => 5,
				'lockout_minutes' => 15,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_login',
				'limit_attempts',
				__('Limit failed login attempts', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'login.limit_attempts',
					'tip' => __(
						'Locks out an IP address after too many failed logins, slowing brute-force attacks. On by default.',
						'yuracode-security',
					),
				),
			),
			array(
				'yuracode-security_login',
				'max_attempts',
				__('Maximum attempts', 'yuracode-security'),
				'number',
				array(
					'path' => 'login.max_attempts',
					'min' => 1,
					'depends_on' => 'login.limit_attempts',
					'tip' => __(
						'How many failed logins are allowed before the IP is locked out. Default 5.',
						'yuracode-security',
					),
				),
			),
			array(
				'yuracode-security_login',
				'lockout_minutes',
				__('Lockout duration (minutes)', 'yuracode-security'),
				'number',
				array(
					'path' => 'login.lockout_minutes',
					'min' => 1,
					'depends_on' => 'login.limit_attempts',
					'tip' => __(
						'How long a locked IP must wait before trying again, in minutes. Default 15.',
						'yuracode-security',
					),
				),
			),
		);
	}
}
