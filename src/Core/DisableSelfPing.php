<?php

namespace YuraCodeSecurity\Core;

class DisableSelfPing {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['disable_self_ping'])) {
			return;
		}

		add_action('pre_ping', array(self::class, 'no_self_ping'));
	}

	public static function no_self_ping(&$links) {
		$home = get_option('home');

		foreach ($links as $key => $link) {
			if (str_starts_with($link, $home)) {
				unset($links[$key]);
			}
		}
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'disable_self_ping' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_frontend',
				'disable_self_ping',
				__('Disable self-pingbacks', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.disable_self_ping',
					'tip' => __(
						'Stops WordPress pinging itself when you link your own posts, which otherwise clutters comments with pingbacks. On by default.',
						'yuracode-security',
					),
				),
			),
		);
	}
}
