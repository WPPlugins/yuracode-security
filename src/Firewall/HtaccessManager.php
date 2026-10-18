<?php

namespace YuraCodeSecurity\Firewall;

use YuraCodeSecurity\Plugin;

// One class owns the whole .htaccess lifecycle (guard, compare, write,
// backup, uploads, cleanup); splitting it would scatter one file's concerns.
// @mago-ignore lint:use-wp-functions, cyclomatic-complexity
class HtaccessManager {
	const MARKER_START = '# BEGIN YuraCode Security';
	const MARKER_END = '# END YuraCode Security';
	const ERROR_TRANSIENT = 'yuracode-security_htaccess_error';
	const SERVER_TRANSIENT = 'yuracode-security_htaccess_unsupported';

	public static function apply_settings($old = null, $new = null) {
		// On multisite the root .htaccess is one file shared by the whole
		// network: only the main site's settings may write it.
		if (!self::current_site_manages_file()) {
			return;
		}

		if (!self::should_apply($old, $new)) {
			return;
		}

		if (!self::server_supports_htaccess()) {
			set_transient(self::SERVER_TRANSIENT, 1, 60);

			return;
		}

		$settings = Plugin::settings();
		$firewall = $settings['firewall'];

		if (empty($firewall['enabled'])) {
			self::remove();

			return;
		}

		$block = Rules8G::block($settings);

		if ('' === $block) {
			self::remove();

			return;
		}

		self::write($block);

		if (!empty($firewall['protect_uploads'])) {
			self::apply_uploads_to_all_sites(true);
		} else {
			self::apply_uploads_to_all_sites(false);
		}
	}

	public static function should_apply($old, $new) {
		// Called without args (activation) => always run.
		// Otherwise only rewrite .htaccess when the firewall slice changed,
		// so unrelated settings saves don't race other .htaccess editors.
		if (!is_array($old) || !is_array($new)) {
			return true;
		}

		$old_firewall = $old['firewall'] ?? null;
		$new_firewall = $new['firewall'] ?? null;

		// A missing slice means we can't compare reliably: run, don't skip.
		if (null === $old_firewall || null === $new_firewall) {
			return true;
		}

		return $old_firewall !== $new_firewall;
	}

	public static function server_supports_htaccess($software = null) {
		if (null === $software) {
			$software = isset($_SERVER['SERVER_SOFTWARE'])
				? sanitize_text_field(wp_unslash((string) $_SERVER['SERVER_SOFTWARE']))
				: '';
		}

		$software = strtolower(trim($software));

		// Unknown (CLI, some hosts, proxies): assume Apache-compatible rather
		// than silently dropping the firewall.
		if ('' === $software) {
			return true;
		}

		// Apache and LiteSpeed (which honors .htaccess) are the only common
		// servers where the rules take effect; nginx, IIS, and others ignore
		// the file entirely.
		return str_contains($software, 'apache') || str_contains($software, 'litespeed');
	}

	public static function write($block) {
		$path = self::path();

		$existing = '';
		if (is_file($path)) {
			$existing = file_get_contents($path);
			if (false === $existing) {
				$existing = '';
			}
		}

		if ('' !== trim($existing)) {
			self::make_backup($path);
		}

		$content = self::strip_block($existing);
		$content = trim($content);
		$block = trim($block);

		if ('' === $content) {
			$new = $block . "\n";
		} else {
			$pos = strpos($content, '# BEGIN WordPress');

			if (false !== $pos) {
				$new = substr($content, 0, $pos) . $block . "\n\n" . substr($content, $pos);
			} else {
				$new = $block . "\n\n" . $content;
			}
		}

		$result = self::write_atomic($path, $new);

		if (false === $result) {
			set_transient(
				self::ERROR_TRANSIENT,
				__('YuraCode Security could not write to the .htaccess file.', 'yuracode-security'),
				60,
			);
		}
	}

	public static function remove() {
		if (!self::current_site_manages_file()) {
			return;
		}

		$path = self::path();

		if (is_file($path)) {
			$existing = file_get_contents($path);

			if (false !== $existing) {
				$content = self::strip_block($existing);

				if (trim($content) !== trim($existing)) {
					self::make_backup($path);

					if ('' === trim($content)) {
						wp_delete_file($path);
					} else {
						self::write_atomic($path, trim($content) . "\n");
					}
				}
			}
		}

		self::apply_uploads_to_all_sites(false);
	}

	public static function write_uploads() {
		$path = self::uploads_path();

		if ('' === $path || !is_dir(dirname($path))) {
			return;
		}

		$block = "# BEGIN YuraCode Security\n<FilesMatch \"\\.(?i:php[0-9]?|phtml|phar)$\">\n\tRequire all denied\n</FilesMatch>\n# END YuraCode Security";

		self::write_marked($path, $block);
	}

	public static function remove_uploads() {
		$path = self::uploads_path();

		if ('' === $path) {
			return;
		}

		self::remove_marked($path);
	}

	/**
	 * Apply or drop the uploads guard on every site of the network.
	 *
	 * Each site has its own uploads directory (uploads/sites/<id> on
	 * multisite), but the toggle lives in the main site's firewall settings,
	 * so one save fans out to all sites. Called only from the managing
	 * (main) site's context.
	 *
	 * @param bool $protect Whether to write (true) or remove (false) the guard.
	 */
	private static function apply_uploads_to_all_sites($protect) {
		$apply = $protect ? 'write_uploads' : 'remove_uploads';

		self::{$apply}();

		if (!is_multisite()) {
			return;
		}

		foreach ((array) get_sites(array('fields' => 'ids', 'number' => 0)) as $site_id) {
			if (is_main_site((int) $site_id)) {
				continue;
			}

			switch_to_blog((int) $site_id);
			self::{$apply}();
			restore_current_blog();
		}
	}

	public static function path() {
		return untrailingslashit(ABSPATH) . '/.htaccess';
	}

	/**
	 * Whether the current site is the one whose settings drive the shared files.
	 *
	 * On a multisite network the root .htaccess is a single file shared by
	 * every site, so only the main site's settings may write it; subsites
	 * show the firewall read-only and never write. Single-site installs
	 * always manage their own file.
	 */
	public static function current_site_manages_file() {
		return !is_multisite() || is_main_site();
	}

	private static function uploads_path() {
		$uploads = wp_get_upload_dir();

		if (empty($uploads['basedir'])) {
			return '';
		}

		return untrailingslashit($uploads['basedir']) . '/.htaccess';
	}

	private static function write_marked($path, $block) {
		$existing = '';

		if (is_file($path)) {
			$existing = file_get_contents($path);

			if (false === $existing) {
				$existing = '';
			}
		}

		if ('' !== trim($existing)) {
			self::make_backup($path);
		}

		$content = self::strip_block(trim($existing));

		if ('' === $content) {
			$new = trim($block) . "\n";
		} else {
			$new = trim($block) . "\n\n" . $content;
		}

		self::write_atomic($path, $new);
	}

	private static function remove_marked($path) {
		if (!is_file($path)) {
			return;
		}

		$existing = file_get_contents($path);

		if (false === $existing) {
			return;
		}

		$content = self::strip_block($existing);

		if (trim($content) === trim($existing)) {
			return;
		}

		self::make_backup($path);

		if ('' === trim($content)) {
			wp_delete_file($path);

			return;
		}

		self::write_atomic($path, trim($content) . "\n");
	}

	private static function strip_block($content) {
		$pattern = '/# BEGIN YuraCode Security.*?# END YuraCode Security\s*/s';

		return preg_replace($pattern, '', $content);
	}

	private static function backup_dir() {
		$uploads = wp_get_upload_dir();

		if (empty($uploads['basedir'])) {
			return '';
		}

		return untrailingslashit($uploads['basedir']) . '/yuracode-security';
	}

	private static function backup_path($path) {
		$dir = self::backup_dir();

		if ('' === $dir) {
			return '';
		}

		// The random token keeps the backup out of direct browser reach (it
		// holds a copy of the site's .htaccess rules) without needing an
		// .htaccess guard, which wp.org forbids inside uploads. The filename
		// stays visible (no leading dot).
		$name =
			(self::uploads_path() === $path ? 'uploads-htaccess' : 'root-htaccess')
			. '-'
			. self::backup_token()
			. '.bak';

		return $dir . '/' . $name;
	}

	// Deterministic per site: HMAC of a fixed string with the site's secret
	// keys, so it needs no option storage and stays unguessable from outside.
	private static function backup_token() {
		return wp_hash('yuracode-security-htaccess-backup');
	}

	private static function make_backup($path) {
		$backup = self::backup_path($path);

		if ('' === $backup) {
			return;
		}

		$dir = dirname($backup);

		if (!is_dir($dir) && !wp_mkdir_p($dir)) {
			return;
		}

		// WordPress' own directory-listing guard; not an Apache config.
		$index = $dir . '/index.php';

		if (!is_file($index)) {
			@file_put_contents($index, "<?php // Silence is golden.\n", LOCK_EX);
		}

		@copy($path, $backup);
	}

	private static function write_atomic($path, $content) {
		// Write to a temp file and rename so Apache never sees a partially
		// written .htaccess (a killed write mid-put otherwise leaves a broken
		// file that can 403 the whole site).
		$tmp = $path . '.tmp';

		$result = @file_put_contents($tmp, $content, LOCK_EX);

		// phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- atomic replace; WP_Filesystem::move() is not atomic and can require FTP credentials.
		if (false === $result || !@rename($tmp, $path)) {
			wp_delete_file($tmp);

			return false;
		}

		return true;
	}

	public static function cleanup_backups() {
		$dir = self::backup_dir();

		if ('' === $dir) {
			return;
		}

		// The token is deterministic, so the exact filenames can be
		// recomputed here without scanning the folder.
		wp_delete_file($dir . '/root-htaccess-' . self::backup_token() . '.bak');
		wp_delete_file($dir . '/uploads-htaccess-' . self::backup_token() . '.bak');
		wp_delete_file($dir . '/index.php');

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- remove the now-empty plugin folder on uninstall.
		@rmdir($dir);
	}
}
