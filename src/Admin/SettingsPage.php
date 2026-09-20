<?php

namespace YuraCodeSecurity\Admin;

use YuraCodeSecurity\Firewall\HtaccessManager;
use YuraCodeSecurity\Plugin;

class SettingsPage {
	const OPTION_GROUP = 'yuracode-security_settings_group';
	const PAGE = 'yuracode-security';

	public static function init() {
		add_action('admin_menu', array(self::class, 'add_menu'));
		add_action('admin_init', array(self::class, 'register_settings'));
		add_action('admin_enqueue_scripts', array(self::class, 'enqueue_assets'));
		add_action('update_option_' . Plugin::OPTION, array(HtaccessManager::class, 'apply_settings'), 10, 2);
		add_action('admin_notices', array(self::class, 'htaccess_notice'));
		add_action('admin_notices', array(self::class, 'htaccess_server_notice'));
		add_action('admin_post_' . AutoUpdate::HANDLE, array(AutoUpdate::class, 'handle'));
	}

	public static function add_menu() {
		add_options_page(
			__('YuraCode Security', 'yuracode-security'),
			__('YuraCode Security', 'yuracode-security'),
			'manage_options',
			self::PAGE,
			array(self::class, 'render'),
		);
	}

	public static function enqueue_assets($hook) {
		if ('settings_page_' . self::PAGE !== $hook) {
			return;
		}

		wp_enqueue_style(
			'yuracode-security-admin',
			YURACODESECURITY_URL . 'assets/admin.css',
			array(),
			YURACODESECURITY_VERSION,
		);
		wp_enqueue_script(
			'yuracode-security-admin',
			YURACODESECURITY_URL . 'assets/admin.js',
			array(),
			YURACODESECURITY_VERSION,
			true,
		);
	}

	public static function register_settings() {
		register_setting(self::OPTION_GROUP, Plugin::OPTION, array('sanitize_callback' => array(
			self::class,
			'sanitize',
		)));
	}

	public static function checkbox_field($args) {
		$value = self::get_path(Plugin::settings(), $args['path']);
		$name = Plugin::OPTION . self::name_path($args['path']);
		$id = isset($args['id']) ? $args['id'] : '';
		?>
		<label class="ycs-switch">
			<input type="checkbox" id="<?php echo esc_attr($id); ?>" name="<?php echo
				esc_attr($name); ?>" value="1" <?php checked(!empty($value)); ?> />
			<span class="ycs-switch__slider"></span>
		</label>
		<?php
	}

	public static function number_field($args) {
		$value = self::get_path(Plugin::settings(), $args['path']);
		$name = Plugin::OPTION . self::name_path($args['path']);
		$id = isset($args['id']) ? $args['id'] : '';
		$min = isset($args['min']) ? (int) $args['min'] : 1;
		?>
		<input type="number" id="<?php echo esc_attr($id); ?>" name="<?php echo esc_attr($name); ?>" value="<?php echo
			esc_attr($value); ?>" min="<?php echo esc_attr((string) $min); ?>" step="1" class="small-text" />
		<?php
	}

	public static function textarea_field($args) {
		$value = self::get_path(Plugin::settings(), $args['path']);
		$name = Plugin::OPTION . self::name_path($args['path']);
		$id = isset($args['id']) ? $args['id'] : '';
		?>
		<textarea id="<?php echo esc_attr($id); ?>" name="<?php echo
			esc_attr($name); ?>" rows="6" class="large-text code"><?php echo esc_textarea($value); ?></textarea>
		<p class="description"><?php esc_html_e(
			'One regex fragment per line, matched against the request URI.',
			'yuracode-security',
		); ?></p>
		<?php
	}

	public static function sanitize($input) {
		$defaults = Plugin::defaults();
		$input = is_array($input) ? $input : array();
		$out = array();

		foreach (Schema::fields() as $field) {
			list($section, $key, $label, $type, $args) = $field;

			$path = explode('.', $args['path']);
			$group = $path[0];
			$name = $path[1];

			if ('checkbox' === $type) {
				$out[$group][$name] = empty($input[$group][$name]) ? 0 : 1;
			} elseif ('number' === $type) {
				$min = isset($args['min']) ? (int) $args['min'] : 1;
				$default = isset($defaults[$group][$name]) ? (int) $defaults[$group][$name] : $min;
				$value = isset($input[$group][$name]) ? (int) $input[$group][$name] : $default;

				$out[$group][$name] = max($min, $value);
			} else {
				$out[$group][$name] = isset($input[$group][$name])
					? sanitize_textarea_field($input[$group][$name])
					: '';
			}
		}

		return $out;
	}

	public static function htaccess_notice() {
		if (!self::on_settings_page()) {
			return;
		}

		if (!get_transient(HtaccessManager::ERROR_TRANSIENT)) {
			return;
		}

		delete_transient(HtaccessManager::ERROR_TRANSIENT);
		?>
		<div class="notice notice-error is-dismissible">
			<p><?php esc_html_e(
				'YuraCode Security could not write to the .htaccess file. Check the file permissions of the WordPress root directory.',
				'yuracode-security',
			); ?></p>
		</div>
		<?php
	}

	public static function htaccess_server_notice() {
		if (!self::on_settings_page()) {
			return;
		}

		if (!get_transient(HtaccessManager::SERVER_TRANSIENT)) {
			return;
		}

		delete_transient(HtaccessManager::SERVER_TRANSIENT);

		// Re-verify before showing: a stale transient (e.g. from a CLI test
		// run) must never produce a wrong notice on a server that does honor
		// .htaccess - this is self-healing.
		if (HtaccessManager::server_supports_htaccess()) {
			return;
		}
		?>
		<div class="notice notice-warning is-dismissible">
			<p><?php esc_html_e(
				'YuraCode Security: this server does not honor .htaccess files (nginx, IIS, and others), so the firewall rules are skipped. The hardening and login-protection features still work.',
				'yuracode-security',
			); ?></p>
		</div>
		<?php
	}

	public static function render() {
		if (!current_user_can('manage_options')) {
			return;
		}

		$extra_tabs = apply_filters('yuracode_security_admin_tabs', array());
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- ycs_tab is display-only UI state (sanitized), not form processing.
		$active_tab = isset($_GET['ycs_tab']) ? sanitize_key(wp_unslash($_GET['ycs_tab'])) : '';

		// Direct links to a tab (?ycs_tab=<id>) only activate known schema
		// sections or extra tabs; anything else falls back to the first tab.
		$known_tabs = array_merge(array_keys(Schema::sections()), array_keys($extra_tabs));

		if (!in_array($active_tab, $known_tabs, true)) {
			$active_tab = '';
		}
		?>
		<div class="wrap ycs-wrap">
			<div class="ycs-header">
				<h1><?php esc_html_e('YuraCode Security', 'yuracode-security'); ?></h1>
				<p class="ycs-subtitle"><?php esc_html_e(
					'Harden WordPress, protect the login form, and deploy the 8G firewall, all from one place.',
					'yuracode-security',
				); ?></p>
			</div>

			<?php AutoUpdate::render(); ?>

			<div class="ycs-tabs" role="tablist">
				<?php self::render_schema_tab_buttons($active_tab); ?>
				<?php self::render_extra_tab_buttons($extra_tabs, $active_tab); ?>
			</div>

			<form method="post" action="options.php" id="ycs-settings-form">
				<?php settings_fields(self::OPTION_GROUP); ?>
				<?php self::render_schema_panels($active_tab); ?>
				<?php submit_button(); ?>
			</form>

			<?php self::render_extra_panels($extra_tabs, $active_tab); ?>
		</div>
		<?php
	}

	private static function render_schema_tab_buttons($active_tab) {
		$first = true;

		foreach (Schema::sections() as $id => $section): ?>
			<button
				type="button"
				role="tab"
				id="tab-<?php echo esc_attr($id); ?>"
				class="ycs-tab<?php echo self::schema_tab_active($id, $active_tab, $first) ? ' is-active' : ''; ?>"
				aria-selected="<?php echo self::schema_tab_active($id, $active_tab, $first) ? 'true' : 'false'; ?>"
				aria-controls="panel-<?php echo esc_attr($id); ?>"
				data-tab="<?php echo esc_attr($id); ?>"
			>
				<?php echo esc_html($section['title']); ?>
			</button>
			<?php

			$first = false;
		endforeach;
	}

	private static function render_extra_tab_buttons($extra_tabs, $active_tab) {
		foreach ($extra_tabs as $id => $tab): ?>
			<button
				type="button"
				role="tab"
				id="tab-<?php echo esc_attr($id); ?>"
				class="ycs-tab<?php echo $active_tab === $id ? ' is-active' : ''; ?>"
				aria-selected="<?php echo $active_tab === $id ? 'true' : 'false'; ?>"
				aria-controls="panel-<?php echo esc_attr($id); ?>"
				data-tab="<?php echo esc_attr($id); ?>"
			>
				<?php echo esc_html($tab['title']); ?>
			</button>
		<?php endforeach;
	}

	private static function render_schema_panels($active_tab) {
		$first = true;

		foreach (Schema::sections() as $id => $section): ?>
			<div
				id="panel-<?php echo esc_attr($id); ?>"
				class="ycs-tab-panel<?php echo self::schema_tab_active($id, $active_tab, $first) ? ' is-active' : ''; ?>"
				role="tabpanel"
				aria-labelledby="tab-<?php echo esc_attr($id); ?>"
			>
				<div class="ycs-card">
					<div class="ycs-card__head">
						<h2><?php echo esc_html($section['title']); ?></h2>
						<?php if (!empty($section['desc'])): ?>
							<p class="description"><?php echo esc_html($section['desc']); ?></p>
						<?php endif; ?>
					</div>
					<div class="ycs-fields">
						<?php self::render_fields($id); ?>
					</div>
				</div>
			</div>
			<?php

			$first = false;
		endforeach;
	}

	private static function render_extra_panels($extra_tabs, $active_tab) {
		if (empty($extra_tabs)) {
			return;
		}
		?>
		<div class="ycs-tab-panels">
			<?php foreach ($extra_tabs as $id => $tab): ?>
				<div
					id="panel-<?php echo esc_attr($id); ?>"
					class="ycs-tab-panel<?php echo $active_tab === $id ? ' is-active' : ''; ?>"
					role="tabpanel"
					aria-labelledby="tab-<?php echo esc_attr($id); ?>"
				>
					<?php if (is_callable($tab['render'])):
						$tab['render']();
					endif; ?>
				</div>
			<?php endforeach; ?>
		</div>
		<?php
	}

	private static function schema_tab_active($id, $active_tab, $first) {
		// No tab selected (or an unknown/extra tab): the first schema tab wins.
		if ('' === $active_tab) {
			return $first;
		}

		return $id === $active_tab;
	}

	private static function on_settings_page() {
		// Firewall notices only belong on the plugin's own settings screen
		// (guideline 11: notices must be limited in scope).
		if (!function_exists('get_current_screen') || !($screen = get_current_screen())) {
			return false;
		}

		return 'settings_page_' . self::PAGE === $screen->id;
	}

	private static function render_fields($section_id) {
		foreach (Schema::fields() as $field) {
			if ($field[0] !== $section_id) {
				continue;
			}

			self::render_field($field);
		}
	}

	private static function render_field($field) {
		list($section, $key, $label, $type, $args) = $field;

		$id = $section . '_' . $key;
		$tip = isset($args['tip']) ? $args['tip'] : '';
		$full = 'textarea' === $type;

		// @mago-expect lint:no-unescaped-output
		echo '<div class="ycs-field' . ($full ? ' ycs-field--full' : '') . '">';

		echo '<div class="ycs-field__label">';
		echo '<label for="' . esc_attr($id) . '">' . esc_html($label) . '</label>';
		if (!empty($args['pro'])) {
			echo ' <span class="ycs-badge">PRO</span>';
		}
		if ('' !== $tip) {
			echo ' <span class="ycs-tip" data-tip="' . esc_attr($tip) . '">?</span>';
		}
		echo '</div>';

		echo '<div class="ycs-field__control">';
		$args['id'] = $id;
		call_user_func(array(self::class, $type . '_field'), $args);
		echo '</div>';

		echo '</div>';
	}

	private static function name_path($path) {
		$parts = explode('.', $path);

		return '[' . implode('][', $parts) . ']';
	}

	private static function get_path($array, $path) {
		$cursor = $array;

		foreach (explode('.', $path) as $part) {
			if (!is_array($cursor) || !array_key_exists($part, $cursor)) {
				return null;
			}

			$cursor = $cursor[$part];
		}

		return $cursor;
	}
}
