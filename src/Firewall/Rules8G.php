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

	public static function block(array $settings, $host = null) {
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

		if (null === $host) {
			$host = self::site_host();
		}

		$localhost = self::is_localhost($host);

		$firewall = $settings['firewall'];

		$out = array();
		$out[] = '# BEGIN YuraCode Security';
		$out[] = '# 8G Firewall v1.5 (Perishable Press) - managed by YuraCode Security';
		$out[] = '';

		foreach ($sections['CORE'] as $line) {
			// The vendored block hardcodes `RewriteBase /`, which is only
			// right for a root install. Use the site's real URL path so
			// subdirectory installs stay correct, as WordPress does in its
			// own block.
			if (str_starts_with(ltrim($line), 'RewriteBase ')) {
				$line = 'RewriteBase ' . self::site_base();
			}

			$out[] = $line;
		}
		$out[] = '';

		// Emitted before the 8G sections so the command-line 404 cannot be
		// preempted by an 8G [F] that would reveal a 403 instead.
		$out = array_merge($out, UserAgentRules::block($firewall));

		foreach (self::CATEGORY_MAP as $section => $key) {
			if (empty($firewall[$key]) || empty($sections[$section])) {
				continue;
			}

			$out[] = '# 8G:[' . $section . ']';
			$loopback_skipped = false;

			// The upstream ruleset flags "localhost" / "127.0.0.1" in query
			// strings and request URIs as attack payloads. On a loopback host
			// those strings appear legitimately (e.g. WordPress' own
			// redirect_to), so skip the two loopback conditions there.
			foreach ($sections[$section] as $line) {
				if ($localhost && self::is_loopback_rule($line)) {
					$loopback_skipped = true;

					continue;
				}

				$out[] = $line;
			}

			if ($loopback_skipped) {
				$out[] = '# 8G loopback rules skipped (localhost development detected)';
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
			// Dotfiles and dotfolders (.git, .env, .svn) are never meant to be
			// served; exempt /.well-known/ so ACME and other well-known URIs
			// keep working. 404 avoids confirming that a hidden path exists.
			$out[] = '<IfModule mod_alias.c>';
			$out[] = "\tRedirectMatch 404 /\\.(?!well-known/)";
			$out[] = '</IfModule>';
			$out[] = '';
			// The wildcard also catches developer copies such as
			// wp-config.php.bak, wp-config.php.txt or wp-config.php~,
			// which would otherwise leak the database credentials.
			$out[] = '<Files "wp-config.php*">';
			$out[] = "\tRequire all denied";
			$out[] = '</Files>';
			$out[] = '';
			// readme.html / license.txt / licencia.txt leak the WordPress
			// version to anyone who fetches them; .htaccess and .htpasswd are
			// already denied by Apache's own <FilesMatch "^\.ht">.
			$out[] = '<FilesMatch "^(php\\.ini|error_log(\\.[0-9][0-9.-]*)?|readme\\.html|license\\.txt|licencia\\.txt|.*\\.(sql|log)(\\.[0-9][0-9.-]*)?(\\.(tar|gz|7z|rar|bz2|zip))?)$">';
			$out[] = "\tRequire all denied";
			$out[] = '</FilesMatch>';
			$out[] = '';
			// Patch leftovers (.orig, .rej), vim swap files (.swp, .swo) and
			// any editor backup ending in ~ can all contain source or
			// credentials; none of them is ever a public asset.
			$out[] = '<FilesMatch "\.(bak|old|orig|rej|save|backup|ini|swo|swp|tmp)$|~$">';
			$out[] = "\tRequire all denied";
			$out[] = '</FilesMatch>';
			$out[] = '';
			// Extension metadata (readme / changelog docs in any common
			// documentation extension, Markdown docs, translation catalogs,
			// and developer metadata such as composer.json and lock files)
			// embeds versions and internal notes. Scoped to plugin,
			// must-use plugin and theme folders so the site's own files and
			// core or uploads catalogs stay reachable.
			$out[] = '<IfModule mod_rewrite.c>';
			$out[] = "\tRewriteRule ^wp-content/(plugins|mu-plugins|themes)/.+/(readme|changelog)(\\.(txt|html?|md|rst|markdown))?$ - [F,L,NC]";
			$out[] = "\tRewriteRule ^wp-content/(plugins|mu-plugins|themes)/.+\\.md$ - [F,L,NC]";
			$out[] = "\tRewriteRule ^wp-content/(plugins|mu-plugins|themes)/.+\\.(po|pot|mo)$ - [F,L,NC]";
			$out[] = "\tRewriteRule ^wp-content/(plugins|mu-plugins|themes)/.+(?:composer\\.(?:json|lock)|package(?:-lock)?\\.json|yarn\\.lock|phpunit\\.xml(?:\\.dist)?)$ - [F,L,NC]";
			$out[] = '</IfModule>';
			$out[] = '';
		}

		if (!empty($firewall['block_archives'])) {
			// Backups and archives are downloadable only when reachable by
			// URL. wp-content/uploads stays exempt: stores and import/download
			// plugins deliver legitimate archives from there.
			$out[] = '# Block backup archives outside wp-content/uploads';
			$out[] = '<IfModule mod_rewrite.c>';
			$out[] = "\tRewriteCond %{REQUEST_URI} !/wp-content/uploads/";
			$out[] = "\tRewriteRule \\.(wpress|zip|tar\\.gz|tgz|7z|rar|sql)$ - [F,L,NC]";
			$out[] = '</IfModule>';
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

	/**
	 * The host WordPress is served on. Prefer the configured `home` host: it is
	 * deterministic and cannot be influenced by a spoofed Host header, so the
	 * rules generated from WP-CLI or cron still detect a localhost install.
	 * Fall back to the request host only when `home` has no usable host.
	 */
	public static function site_host() {
		$parsed = wp_parse_url((string) get_option('home'), PHP_URL_HOST);

		if (is_string($parsed) && '' !== $parsed) {
			return $parsed;
		}

		return isset($_SERVER['HTTP_HOST']) ? sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_HOST'])) : '';
	}

	public static function is_localhost($host) {
		$host = strtolower(trim((string) $host));

		// Host header injection guard: a bare path means no real host.
		if ('' === $host || str_contains($host, '/')) {
			return false;
		}

		// Strip an explicit port: [::1]:8080 -> ::1, localhost:8080 ->
		// localhost. Bare IPv6 (::1) has no port and stays untouched.
		$m = array();
		if (1 === preg_match('/^\[([^\]]+)\](?::\d+)?$/', $host, $m)) {
			$host = $m[1];
		}

		$m = array();
		if (1 === preg_match('/^([^:]+):\d+$/', $host, $m)) {
			$host = $m[1];
		}

		if ('localhost' === $host || str_ends_with($host, '.localhost')) {
			return true;
		}

		return 1 === preg_match('/^(127(\.|:)|::1)/', $host);
	}

	private static function is_loopback_rule($line) {
		return 1 === preg_match('/localhost|127/i', $line);
	}

	/**
	 * URL path of the site with a trailing slash, e.g. "/" or "/blog/".
	 * The vendored 8G CORE block hardcodes `RewriteBase /`, which only fits a
	 * root install; subdirectory sites need their own base, as WordPress
	 * writes it into the `# BEGIN WordPress` block.
	 */
	private static function site_base() {
		$path = wp_parse_url((string) get_option('home'), PHP_URL_PATH);

		if (!is_string($path) || '' === $path) {
			return '/';
		}

		return trailingslashit('/' . ltrim($path, '/'));
	}
}
