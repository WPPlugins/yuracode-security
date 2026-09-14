<?php

namespace YuraCodeSecurity;

class Autoloader {
	const PREFIX = 'YuraCodeSecurity\\';

	public static function register() {
		spl_autoload_register(array(self::class, 'autoload'));
	}

	public static function autoload($class) {
		if (strncmp($class, self::PREFIX, strlen(self::PREFIX)) !== 0) {
			return;
		}

		$relative = substr($class, strlen(self::PREFIX));
		$file = __DIR__ . '/' . str_replace('\\', '/', $relative) . '.php';

		if (is_file($file)) {
			require $file;
		}
	}
}
