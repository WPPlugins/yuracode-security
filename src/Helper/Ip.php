<?php

namespace Bollwerk\Helper;

class Ip {
	public static function current() {
		if (!empty($_SERVER['REMOTE_ADDR'])) {
			return sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR']));
		}

		return '';
	}

	public static function key() {
		$ip = self::current();

		return 'bollwerk_attempts_' . md5($ip ? $ip : 'unknown');
	}
}
