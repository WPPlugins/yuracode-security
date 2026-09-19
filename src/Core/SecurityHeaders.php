<?php

namespace YuraCodeSecurity\Core;

class SecurityHeaders {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['security_headers'])) {
			return;
		}

		add_filter('wp_headers', array(self::class, 'add_headers'));
	}

	/**
	 * Add a conservative set of response headers, each only when no other
	 * plugin or the host already set it (case-insensitive), so nothing is
	 * clobbered. Deliberately excludes HSTS, CSP, and Permissions-Policy:
	 * they can break a site or lock a user out, which this plugin never does.
	 */
	public static function add_headers($headers) {
		if (!is_array($headers)) {
			return $headers;
		}

		$defaults = array(
			'X-Content-Type-Options' => 'nosniff',
			'Referrer-Policy' => 'strict-origin-when-cross-origin',
			'X-Frame-Options' => 'SAMEORIGIN',
		);

		$existing = array_map('strtolower', array_keys($headers));

		foreach ($defaults as $name => $value) {
			if (in_array(strtolower($name), $existing, true)) {
				continue;
			}

			$headers[$name] = $value;
		}

		return $headers;
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'security_headers' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_frontend',
				'security_headers',
				__('Send security headers', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.security_headers',
					'tip' => __(
						'Adds standard safety headers to every page: browsers stop guessing file types, send less referrer information, and refuse to embed your site in a frame on another site. On by default.',
						'yuracode-security',
					),
				),
			),
		);
	}
}
