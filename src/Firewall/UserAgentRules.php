<?php

namespace Bollwerk\Firewall;

/**
 * Apache-level user-agent guards for the managed .htaccess block.
 *
 * Structural browser checks fail closed, so they ride the existing
 * `user_agent` toggle and answer 403: a crawler retries later instead of
 * dropping the URL. Command-line clients are opt-in and answer 404, so a
 * scanner cannot tell that its user agent was filtered.
 */
class UserAgentRules {
	public static function block(array $firewall) {
		$structural = empty($firewall['user_agent'])
			? array()
			: array(
				'SetEnvIf User-Agent "^(?!.*KHTML).*Chrome/" bollwerk_bad_ua',
				'SetEnvIf User-Agent "Chrome/\d+(\.\d+)?(?![\d.])" bollwerk_bad_ua',
				'SetEnvIf User-Agent "^Mozilla/5\.0 \((Windows NT|X11|Macintosh|iPhone|iPad|Linux)[^)]*\)$" bollwerk_bad_ua',
				'SetEnvIf User-Agent "^Googlebot/" bollwerk_bad_ua',
				'SetEnvIf User-Agent "[<>]" bollwerk_bad_ua',
				'SetEnvIfNoCase User-Agent "visionheight" bollwerk_bad_ua',
			);

		$cli = empty($firewall['block_cli_tools'])
			? array()
			: array(
				'SetEnvIfNoCase User-Agent "^(python-requests|python-urllib|wget|git)/" bollwerk_cli_ua',
			);

		if (array() === $structural && array() === $cli) {
			return array();
		}

		$out = array();
		$out[] = '# Block spoofed browsers and command-line tools';
		$out[] = '<IfModule mod_setenvif.c>';
		foreach (array_merge($structural, $cli) as $rule) {
			$out[] = "\t" . $rule;
		}
		$out[] = '</IfModule>';
		$out[] = '';

		if (array() !== $structural) {
			// Authorization runs before the rewrite phase, so a blocked client
			// never reaches WordPress.
			$out[] = '<IfModule mod_authz_core.c>';
			$out[] = '<RequireAll>';
			$out[] = "\tRequire all granted";
			$out[] = "\tRequire not env bollwerk_bad_ua";
			$out[] = '</RequireAll>';
			$out[] = '</IfModule>';
			$out[] = '';
		}

		if (array() !== $cli) {
			// no-store keeps a caching proxy from serving this 404 to real
			// visitors, which a plain 403 would never risk.
			$out[] = '<IfModule mod_rewrite.c>';
			$out[] = "\tRewriteCond %{ENV:bollwerk_cli_ua} =1";
			$out[] = "\tRewriteRule ^ - [R=404,L]";
			$out[] = '</IfModule>';
			$out[] = '<IfModule mod_headers.c>';
			$out[] = "\tHeader always set Cache-Control \"no-store\" env=bollwerk_cli_ua";
			$out[] = '</IfModule>';
			$out[] = '';
		}

		return $out;
	}
}
