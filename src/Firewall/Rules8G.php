<?php

namespace YuraCodeSecurity\Firewall;

class Rules8G {
	const CATEGORY_MAP = array(
		'QUERY STRING' => 'query_string',
		'REQUEST URI' => 'request_uri',
		'USER AGENT' => 'user_agent',
		'HTTP REFERRER' => 'referrer',
		'HTTP COOKIE' => 'cookie',
		'REQUEST METHOD' => 'request_method',
	);

	public static function block(array $settings) {
		$file = YURACODESECURITY_DIR . 'rules/8G-Firewall.txt';

		if (!is_file($file)) {
			return '';
		}

		$raw = file_get_contents($file);

		if (false === $raw) {
			return '';
		}

		$sections = self::parse($raw);

		if (!isset($sections['CORE'])) {
			return '';
		}

		$firewall = $settings['firewall'];

		$out = array();
		$out[] = '# BEGIN YuraCode Security';
		$out[] = '# 8G Firewall v1.5 (Perishable Press) - managed by YuraCode Security';
		$out[] = '';

		foreach ($sections['CORE'] as $line) {
			$out[] = $line;
		}
		$out[] = '';

		foreach (self::CATEGORY_MAP as $section => $key) {
			if (empty($firewall[$key]) || empty($sections[$section])) {
				continue;
			}

			$out[] = '# 8G:[' . $section . ']';
			foreach ($sections[$section] as $line) {
				$out[] = $line;
			}
			$out[] = '';
		}

		$out = array_merge($out, self::hardening_block($firewall));

		// Add-on .htaccess sections via a filter: each entry is
		// [key, file, label] and renders when the merged settings have
		// the key enabled. The base knows nothing about add-on keys.
		foreach (apply_filters('yuracode_security_firewall_sections', array()) as $entry) {
			if (
				empty($entry['key'])
				|| empty($entry['file'])
				|| empty($firewall[$entry['key']])
				|| !is_file($entry['file'])
			) {
				continue;
			}

			$out = array_merge($out, self::section_block($entry['file'], $entry['label']));
		}

		$out[] = '# END YuraCode Security';

		return implode("\n", $out);
	}

	private static function section_block($file, $label) {
		if (!is_file($file)) {
			return array();
		}

		$raw = file_get_contents($file);

		if (false === $raw) {
			return array();
		}

		$out = array();
		$out[] = '# 8G:[' . $label . ']';

		// Emit the block verbatim but drop the header and the redundant
		// RewriteEngine directive (CORE already sets it).
		foreach (preg_split('/\r\n|\n|\r/', $raw) as $line) {
			if (
				'' === trim($line)
				|| str_starts_with(ltrim($line), '#')
				|| str_starts_with(ltrim($line), 'RewriteEngine')
			) {
				continue;
			}

			$out[] = $line;
		}

		$out[] = '';

		return $out;
	}

	private static function hardening_block(array $firewall) {
		$out = array();

		if (!empty($firewall['protect_config'])) {
			$out[] = '# Protect wp-config.php and sensitive files';
			$out[] = '<Files wp-config.php>';
			$out[] = "\tRequire all denied";
			$out[] = '</Files>';
			$out[] = '';
			$out[] = '<FilesMatch "^(wp-config\\.php|php\\.ini|error_log|.*\\.(sql|log)(\\.(tar|gz|7z|rar|bz2|zip))?)$">';
			$out[] = "\tRequire all denied";
			$out[] = '</FilesMatch>';
			$out[] = '';
		}

		if (!empty($firewall['block_includes'])) {
			$out[] = '# Block direct access to wp-includes PHP files';
			$out[] = '<IfModule mod_rewrite.c>';
			$out[] = "\tRewriteRule ^wp-admin/includes/ - [F,L]";
			$out[] = "\tRewriteRule !^wp-includes/ - [S=3]";
			$out[] = "\tRewriteRule ^wp-includes/[^/]+\\.php$ - [F,L]";
			$out[] = "\tRewriteRule ^wp-includes/js/tinymce/langs/.+\\.php - [F,L]";
			$out[] = "\tRewriteRule ^wp-includes/theme-compat/ - [F,L]";
			$out[] = '</IfModule>';
			$out[] = '';
		}

		return $out;
	}

	private static function parse($raw) {
		$lines = preg_split('/\r\n|\n|\r/', $raw);
		$sections = array();
		$current = null;

		if (false === $lines) {
			return $sections;
		}

		foreach ($lines as $line) {
			$m = array();
			if (preg_match('/^#\s*8G:\[(.*)\]$/', $line, $m)) {
				$current = $m[1];
				$sections[$current] = array();
				continue;
			}

			if (null === $current) {
				continue;
			}

			$trimmed = trim($line);

			if ('' === $trimmed || str_starts_with($trimmed, '#')) {
				continue;
			}

			$sections[$current][] = $line;
		}

		return $sections;
	}
}
