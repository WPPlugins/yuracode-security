<?php

namespace YuraCodeSecurity\Helper;

class Headers {
	public static function remove_pingback($headers) {
		unset($headers['X-Pingback']);

		return $headers;
	}
}
