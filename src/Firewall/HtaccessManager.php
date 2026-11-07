<?php

namespace Bollwerk\Firewall;

use Bollwerk\Plugin;

// One class owns the whole .htaccess lifecycle (guard, compare, write,
// backup, uploads, cleanup); splitting it would scatter one file's concerns.
// @mago-ignore lint:use-wp-functions, cyclomatic-complexity
class HtaccessManager {
	const MARKER_START = '# BEGIN Bollwerk';
	const MARKER_END = '# END Bollwerk';
	const LEGACY_MARKER_START = '# BEGIN YuraCode Security';
	const LEGACY_MARKER_END = '# END YuraCode Security';
	const ERROR_TRANSIENT = 'bollwerk_htaccess_error';
	const SERVER_TRANSIENT = 'bollwerk_htaccess_unsupported';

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
		$previous = self::read_existing($path);

		// An unreadable file may still be valid for Apache; never replace what
		// we could not read, or every other rule in it would be lost.
		if (false === $previous) {
			self::mark_write_error();

			return;
		}

		if (null !== $previous && self::has_dangling_marker($previous)) {
			self::mark_write_error();

			return;
		}

		if (null !== $previous && '' !== trim($previous)) {
			self::make_backup($path);
		}

		$content = trim(self::strip_block(null === $previous ? '' : $previous));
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

		if (!self::write_verified($path, $new, $previous)) {
			self::mark_write_error();
		}
	}

	public static function remove() {
		if (!self::current_site_manages_file()) {
			return;
		}

		$path = self::path();
		$previous = self::read_existing($path);

		if (null !== $previous && false !== $previous) {
			$content = self::strip_block($previous);

			if (trim($content) !== trim($previous)) {
				self::make_backup($path);

				if ('' === trim($content)) {
					wp_delete_file($path);
				} elseif (!self::write_verified($path, trim($content) . "\n", $previous)) {
					self::mark_write_error();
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

		// Deny the whole PHP handler family in uploads, including handler
		// names some hosts map (phtml/phtm/pht/phar/phps) and multi-digit
		// versions. This is a local <FilesMatch>, so it survives PATH_INFO,
		// letter case, and child .htaccess rewrite rules.
		$block = "# BEGIN Bollwerk\n<FilesMatch \"\\.(?i:php[0-9]*|phtml|phtm|pht|phar|phps)$\">\n\tRequire all denied\n</FilesMatch>\n# END Bollwerk";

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
		$previous = self::read_existing($path);

		if (false === $previous) {
			self::mark_write_error();

			return;
		}

		if (null !== $previous && self::has_dangling_marker($previous)) {
			self::mark_write_error();

			return;
		}

		if (null !== $previous && '' !== trim($previous)) {
			self::make_backup($path);
		}

		$content = trim(self::strip_block(null === $previous ? '' : $previous));

		if ('' === $content) {
			$new = trim($block) . "\n";
		} else {
			$new = trim($block) . "\n\n" . $content;
		}

		if (!self::write_verified($path, $new, $previous)) {
			self::mark_write_error();
		}
	}

	private static function remove_marked($path) {
		$previous = self::read_existing($path);

		if (null === $previous || false === $previous) {
			return;
		}

		$content = self::strip_block($previous);

		if (trim($content) === trim($previous)) {
			return;
		}

		self::make_backup($path);

		if ('' === trim($content)) {
			wp_delete_file($path);

			return;
		}

		if (!self::write_verified($path, trim($content) . "\n", $previous)) {
			self::mark_write_error();
		}
	}

	private static function strip_block($content) {
		$legacy = preg_quote(self::LEGACY_MARKER_START, '/') . '.*?' . preg_quote(self::LEGACY_MARKER_END, '/');
		$pattern = '/(?:# BEGIN Bollwerk.*?# END Bollwerk|' . $legacy . ')\s*/s';

		return preg_replace($pattern, '', $content) ?? '';
	}

	/**
	 * Whether the managed block markers are incomplete, duplicated, or out of
	 * order.
	 *
	 * A half-written or hand-edited block is no longer something strip_block()
	 * can identify reliably. Rewriting around it would add a second block and
	 * leave the broken one live, so the writer refuses instead of guessing.
	 */
	private static function has_dangling_marker($content) {
		$starts = substr_count($content, self::MARKER_START);
		$ends = substr_count($content, self::MARKER_END);

		if (0 === $starts && 0 === $ends) {
			return false;
		}

		if (1 !== $starts || 1 !== $ends) {
			return true;
		}

		$start = strpos($content, self::MARKER_START);
		$end = strpos($content, self::MARKER_END);

		if (false === $start || false === $end) {
			return true;
		}

		return $start > $end;
	}

	private static function backup_dir() {
		$uploads = wp_get_upload_dir();

		if (empty($uploads['basedir'])) {
			return '';
		}

		return untrailingslashit($uploads['basedir']) . '/bollwerk';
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
		return wp_hash('bollwerk-htaccess-backup');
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

	/**
	 * Read a file the writer may modify.
	 *
	 * @return string|null|false Null when it does not exist, false when it
	 *                          exists but cannot be read.
	 */
	private static function read_existing($path) {
		if (!is_file($path)) {
			return null;
		}

		$content = @file_get_contents($path);

		return false === $content ? false : $content;
	}

	/**
	 * Write, read back, and restore the previous bytes if either step fails.
	 *
	 * A byte comparison cannot prove Apache parses the result, but it catches
	 * a failed or partial write, and restoring keeps a half-written file from
	 * staying live (a broken .htaccess can 500 the whole site).
	 */
	private static function write_verified($path, $content, $previous) {
		if (!self::write_atomic($path, $content)) {
			self::restore_previous($path, $previous);

			return false;
		}

		$written = file_get_contents($path);

		if ($written === $content) {
			return true;
		}

		self::restore_previous($path, $previous);

		return false;
	}

	private static function restore_previous($path, $previous) {
		if (null === $previous) {
			wp_delete_file($path);

			return;
		}

		self::write_atomic($path, $previous);
	}

	private static function mark_write_error() {
		set_transient(
			self::ERROR_TRANSIENT,
			__('Bollwerk could not write to the .htaccess file.', 'yuracode-security'),
			60,
		);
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
