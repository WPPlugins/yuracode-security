<?php

namespace YuraCodeSecurity\Firewall;

/**
 * Detects a missing WordPress rewrite block in the root .htaccess.
 *
 * The firewall writes its own block into the same .htaccess and preserves
 * `# BEGIN WordPress` when present, but a hand-edited or truncated file can
 * drop it. Then Apache 404s every extensionless route before WordPress runs,
 * so a hidden login URL, /wp-json/, and other rewrites stop working. That
 * looks like a plugin conflict long before anyone suspects the .htaccess.
 */
class RewriteCheck {
	/**
	 * Whether pretty URLs are stranded because core's rewrite block is gone.
	 *
	 * Pure and filesystem-free so it stays testable offline. Plain permalinks
	 * and servers that ignore .htaccess never need the block.
	 *
	 * @param bool   $server_supports     Whether the server honors .htaccess.
	 * @param string $permalink_structure The site's permalink structure.
	 * @param string $htaccess            Current root .htaccess contents.
	 */
	public static function missing($server_supports, $permalink_structure, $htaccess): bool {
		if (!$server_supports || '' === $permalink_structure) {
			return false;
		}

		return !str_contains($htaccess, '# BEGIN WordPress');
	}

	/**
	 * Read the root .htaccess and report whether core's rewrite block is gone.
	 */
	public static function wordpress_block_missing(): bool {
		$htaccess = '';
		$path = HtaccessManager::path();

		if (is_file($path)) {
			$content = file_get_contents($path);

			if (false !== $content) {
				$htaccess = $content;
			}
		}

		return self::missing(
			HtaccessManager::server_supports_htaccess(),
			(string) get_option('permalink_structure'),
			$htaccess,
		);
	}
}
