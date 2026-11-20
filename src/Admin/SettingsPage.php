<?php

namespace Bollwerk\Admin;

use Bollwerk\Firewall\HtaccessManager;
use Bollwerk\Firewall\RewriteCheck;
use Bollwerk\Plugin;

class SettingsPage {
	const OPTION_GROUP = 'bollwerk_settings_group';
	const PAGE = 'bollwerk';

	// Placeholder tab on subsites of a multisite network: the firewall is
	// network-managed, so its real sections collapse into this read-only one.
	const NETWORK_FIREWALL_SECTION = 'bollwerk_network_firewall';

	public static function init() {
		add_action('admin_menu', array(self::class, 'add_menu'));
		add_action('admin_init', array(self::class, 'register_settings'));
		add_action('admin_enqueue_scripts', array(self::class, 'enqueue_assets'));
		add_action('update_option_' . Plugin::OPTION, array(HtaccessManager::class, 'apply_settings'), 10, 2);
		add_action('admin_notices', array(self::class, 'htaccess_notice'));
		add_action('admin_notices', array(self::class, 'htaccess_server_notice'));
		add_action('admin_notices', array(self::class, 'rewrite_block_notice'));
		add_action('admin_post_' . AutoUpdate::HANDLE, array(AutoUpdate::class, 'handle'));
		AddOn::init();
	}

	public static function add_menu() {
		add_options_page(
			__('Bollwerk', 'yuracode-security'),
			__('Bollwerk', 'yuracode-security'),
			'manage_options',
			self::PAGE,
			array(
				self::class,
				'render',
			),
		);
	}

	public static function enqueue_assets($hook) {
		if ('settings_page_' . self::PAGE !== $hook) {
			return;
		}

		wp_enqueue_style('bollwerk-admin', BOLLWERK_URL . 'assets/admin.css', array(), BOLLWERK_VERSION);
		wp_enqueue_script('bollwerk-admin', BOLLWERK_URL . 'assets/admin.js', array(), BOLLWERK_VERSION, true);
	}

	public static function register_settings() {
		register_setting(self::OPTION_GROUP, Plugin::OPTION, array('sanitize_callback' => array(
			self::class,
			'sanitize',
		)));
	}

	public static function sanitize($input) {
		$defaults = Plugin::defaults();
		$input = is_array($input) ? $input : array();
		$manages_file = HtaccessManager::current_site_manages_file();
		$out = array();

		foreach (Schema::fields() as $field) {
			list($section, $key, $label, $type, $args) = $field;

			// The firewall is network-managed on multisite: subsites don't
			// render its fields, so its keys are dropped here, exactly like
			// Pro keys after a license lapse.
			if (!$manages_file && self::is_firewall_section($section)) {
				continue;
			}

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
			} elseif ('text' === $type) {
				$out[$group][$name] = isset($input[$group][$name]) ? sanitize_text_field($input[$group][$name]) : '';
			} else {
				$out[$group][$name] = isset($input[$group][$name])
					? sanitize_textarea_field($input[$group][$name])
					: '';
			}
		}

		return $out;
	}

	public static function htaccess_notice() {
		if (!self::on_settings_page() || !HtaccessManager::current_site_manages_file()) {
			return;
		}

		if (!get_transient(HtaccessManager::ERROR_TRANSIENT)) {
			return;
		}

		delete_transient(HtaccessManager::ERROR_TRANSIENT);
		?>
		<div class="notice notice-error is-dismissible">
			<p><?php esc_html_e(
				'Bollwerk could not write to the .htaccess file. Check the file permissions of the WordPress root directory.',
				'yuracode-security',
			); ?></p>
		</div>
		<?php
	}

	public static function htaccess_server_notice() {
		if (!self::on_settings_page() || !HtaccessManager::current_site_manages_file()) {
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
				'Bollwerk: this server does not honor .htaccess files (nginx, IIS, and others), so the firewall rules are skipped. The hardening and login-protection features still work.',
				'yuracode-security',
			); ?></p>
		</div>
		<?php
	}

	/**
	 * Warn when core's rewrite block is missing from .htaccess.
	 *
	 * Our firewall owns no core rules, but it shares the file, and a
	 * hand-edited .htaccess can drop the WordPress block. Without it every
	 * extensionless route (a hidden login URL, /wp-json/) 404s at Apache
	 * before WordPress loads, which looks like a plugin conflict.
	 */
	public static function rewrite_block_notice() {
		if (
			!self::on_settings_page()
			|| !current_user_can('manage_options')
			|| !HtaccessManager::current_site_manages_file()
		) {
			return;
		}

		if (!RewriteCheck::wordpress_block_missing()) {
			return;
		}
		?>
		<div class="notice notice-warning is-dismissible">
			<p><?php esc_html_e(
				'The WordPress rewrite rules are missing from your .htaccess, so custom routes such as a hidden login URL or /wp-json/ return a 404. Open Settings > Permalinks and save changes to restore them.',
				'yuracode-security',
			); ?></p>
		</div>
		<?php
	}

	public static function render() {
		if (!current_user_can('manage_options')) {
			return;
		}

		$extra_tabs = apply_filters('bollwerk_admin_tabs', array());
		// Appended after the filter so the add-on tab always sits last, after
		// any tab the add-on itself registers.
		$extra_tabs[AddOn::TAB] = AddOn::tab();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- bollwerk_tab is display-only UI state (sanitized), not form processing.
		$active_tab = isset($_GET['bollwerk_tab']) ? sanitize_key(wp_unslash($_GET['bollwerk_tab'])) : '';

		// Direct links to a tab (?bollwerk_tab=<id>) only activate known schema
		// sections or extra tabs; anything else falls back to the first tab.
		$schema_tabs = array_keys(self::visible_sections());
		$known_tabs = array_merge($schema_tabs, array_keys($extra_tabs));

		if (!in_array($active_tab, $known_tabs, true)) {
			$active_tab = '';
		}

		// Extra tabs render outside the settings form and have nothing to
		// save, so the form's submit button stays out of their panels.
		$schema_active = '' === $active_tab || in_array($active_tab, $schema_tabs, true);
		?>
		<div class="wrap bollwerk-wrap">
			<div class="bollwerk-header">
				<h1><?php esc_html_e('Bollwerk', 'yuracode-security'); ?></h1>
				<p class="bollwerk-subtitle"><?php esc_html_e(
					'Harden WordPress, protect the login form, and deploy the 8G firewall, all from one place.',
					'yuracode-security',
				); ?></p>
			</div>

			<?php AutoUpdate::render(); ?>

			<div class="bollwerk-tabs" role="tablist">
				<?php self::render_schema_tab_buttons($active_tab); ?>
				<?php self::render_extra_tab_buttons($extra_tabs, $active_tab); ?>
			</div>

			<form method="post" action="options.php" id="bollwerk-settings-form">
				<?php settings_fields(self::OPTION_GROUP); ?>
				<?php self::render_schema_panels($active_tab); ?>
				<?php

				if ($schema_active) {
					submit_button();
				}
				?>
			</form>

			<?php self::render_extra_panels($extra_tabs, $active_tab); ?>
		</div>
		<?php
	}

	private static function render_schema_tab_buttons($active_tab) {
		$first = true;

		foreach (self::visible_sections() as $id => $section): ?>
			<button
				type="button"
				role="tab"
				id="tab-<?php echo esc_attr($id); ?>"
				class="bollwerk-tab<?php echo self::schema_tab_active($id, $active_tab, $first) ? ' is-active' : ''; ?>"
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
				class="bollwerk-tab<?php echo $active_tab === $id ? ' is-active' : ''; ?>"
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

		foreach (self::visible_sections() as $id => $section): ?>
			<div
				id="panel-<?php echo esc_attr($id); ?>"
				class="bollwerk-tab-panel<?php echo
					self::schema_tab_active($id, $active_tab, $first) ? ' is-active' : ''; ?>"
				role="tabpanel"
				aria-labelledby="tab-<?php echo esc_attr($id); ?>"
			>
				<div class="bollwerk-card">
					<div class="bollwerk-card__head">
						<h2><?php echo esc_html($section['title']); ?></h2>
						<?php if (!empty($section['desc'])): ?>
							<p class="description"><?php echo esc_html($section['desc']); ?></p>
						<?php endif; ?>
					</div>
					<div class="bollwerk-fields">
						<?php

						if (self::NETWORK_FIREWALL_SECTION === $id) {
							echo
								'<p class="description">'
									. esc_html__(
										'The firewall rules live in the one .htaccess file in the WordPress root that every site on this network shares, so they are configured on the main site. Open Settings > Bollwerk there. The hardening and login-protection settings on this page apply to this site only.',
										'yuracode-security',
									)
									. '</p>';
						} else {
							FieldRenderer::render_fields($id);
						}
						?>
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
		<div class="bollwerk-tab-panels">
			<?php foreach ($extra_tabs as $id => $tab): ?>
				<div
					id="panel-<?php echo esc_attr($id); ?>"
					class="bollwerk-tab-panel<?php echo $active_tab === $id ? ' is-active' : ''; ?>"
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

	private static function visible_sections() {
		return self::sections_for_context(Schema::sections(), HtaccessManager::current_site_manages_file());
	}

	/**
	 * Sections as the current context shows them; pure, so the multisite
	 * branch stays testable on a single-site install.
	 *
	 * On a subsite of a multisite network the firewall sections collapse
	 * into a single read-only tab: the rules live in the one .htaccess the
	 * network shares and are managed on the main site.
	 *
	 * @param array $sections     Schema sections, id => section.
	 * @param bool  $site_manages Whether the current site writes the .htaccess.
	 */
	public static function sections_for_context($sections, $site_manages) {
		if ($site_manages) {
			return $sections;
		}

		$out = array();

		foreach ((array) $sections as $id => $section) {
			if (self::is_firewall_section($id)) {
				continue;
			}

			$out[$id] = $section;
		}

		$out[self::NETWORK_FIREWALL_SECTION] = array(
			'title' => __('Firewall', 'yuracode-security'),
			'desc' => __(
				'The firewall protects the entire network and is managed on the main site.',
				'yuracode-security',
			),
		);

		return $out;
	}

	/**
	 * Whether a schema section belongs to the network-managed firewall.
	 *
	 * Add-ons registering firewall sections reuse the `bollwerk_firewall*`
	 * prefix, so they collapse on subsites too.
	 */
	private static function is_firewall_section($id) {
		return str_starts_with((string) $id, 'bollwerk_firewall');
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
}
