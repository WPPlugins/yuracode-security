<?php

namespace Bollwerk\Admin;

use Bollwerk\Plugin;

/**
 * Renders a single settings-schema field.
 *
 * Split out of SettingsPage so that class stays within the project's
 * complexity budget. Each control is a `{type}_field()` method matching the
 * schema `type`, dispatched by SettingsPage::render_field().
 */
class FieldRenderer {
	public static function checkbox_field($args) {
		$value = self::get_path(Plugin::settings(), $args['path']);
		$name = Plugin::OPTION . self::name_path($args['path']);
		$id = isset($args['id']) ? $args['id'] : '';
		?>
		<label class="bollwerk-switch">
			<input type="checkbox" id="<?php echo esc_attr($id); ?>" name="<?php echo esc_attr(
				$name,
			); ?>" value="1" <?php checked(!empty($value)); ?> <?php disabled(!empty($args['disabled'])); ?> />
			<span class="bollwerk-switch__slider"></span>
		</label>
		<?php
	}

	public static function number_field($args) {
		$value = self::get_path(Plugin::settings(), $args['path']);
		$name = Plugin::OPTION . self::name_path($args['path']);
		$id = isset($args['id']) ? $args['id'] : '';
		$min = isset($args['min']) ? (int) $args['min'] : 1;

		// autocomplete + a sub-2 size keep password managers (KeePassXC keys
		// its TOTP heuristic off "code" in the id/name, and every option name
		// here contains "yuracode") from flagging this as a one-time-code
		// field. The visible width comes from WP's .small-text, not `size`.
		?>
		<input type="number" autocomplete="off" size="1" id="<?php echo esc_attr($id); ?>" name="<?php echo esc_attr(
			$name,
		); ?>" value="<?php echo esc_attr($value); ?>" min="<?php echo esc_attr(
			(string) $min,
		); ?>" step="1" class="small-text" <?php disabled(!empty($args['disabled'])); ?> />
		<?php
	}

	public static function text_field($args) {
		$value = self::get_path(Plugin::settings(), $args['path']);
		$name = Plugin::OPTION . self::name_path($args['path']);
		$id = isset($args['id']) ? $args['id'] : '';
		$placeholder = isset($args['placeholder']) ? $args['placeholder'] : '';
		$maxlength = isset($args['maxlength']) ? (int) $args['maxlength'] : 200;

		// A real maxlength doubles as the password-manager guard documented
		// on number_field(): any value above a TOTP code length makes
		// KeePassXC skip the field.
		?>
		<input type="text" autocomplete="off" maxlength="<?php echo esc_attr(
			(string) $maxlength,
		); ?>" id="<?php echo esc_attr($id); ?>" name="<?php

		echo esc_attr($name); ?>" value="<?php echo esc_attr($value); ?>" placeholder="<?php echo esc_attr(
			$placeholder,
		); ?>" class="regular-text code" <?php disabled(!empty($args['disabled'])); ?> />
		<?php
	}

	public static function textarea_field($args) {
		$value = self::get_path(Plugin::settings(), $args['path']);
		$name = Plugin::OPTION . self::name_path($args['path']);
		$id = isset($args['id']) ? $args['id'] : '';
		?>
		<textarea id="<?php echo esc_attr($id); ?>" name="<?php echo esc_attr(
			$name,
		); ?>" rows="6" class="large-text code" <?php disabled(!empty($args['disabled'])); ?>><?php echo esc_textarea(
			$value,
		); ?></textarea>
		<p class="description"><?php esc_html_e(
			'One regex fragment per line, matched against the request URI.',
			'yuracode-security',
		); ?></p>
		<?php
	}

	/**
	 * Whether a field is greyed out and its control disabled.
	 *
	 * `'depends_on' => '<settings path>'` greys it while that toggle is off
	 * (the value is kept). `'disabled' => true` is a hard, server-computed
	 * disable: the control is not submitted, so it resets to its default.
	 */
	public static function is_disabled(array $args): bool {
		if (!empty($args['disabled'])) {
			return true;
		}

		if (empty($args['depends_on']) || !is_string($args['depends_on'])) {
			return false;
		}

		return empty(self::get_path(Plugin::settings(), $args['depends_on']));
	}

	/**
	 * Render every field of one schema section.
	 */
	public static function render_fields($section_id) {
		foreach (Schema::fields() as $field) {
			if ($field[0] !== $section_id) {
				continue;
			}

			self::render_field($field);
		}
	}

	/**
	 * Render one field: label (with PRO badge and tip) plus its control.
	 */
	private static function render_field($field) {
		list($section, $key, $label, $type, $args) = $field;

		$id = $section . '_' . $key;
		$tip = isset($args['tip']) ? $args['tip'] : '';
		$full = 'textarea' === $type;
		$depends_id = self::dependency_id(isset($args['depends_on']) ? $args['depends_on'] : '');
		$disabled = self::is_disabled($args);
		$classes =
			'bollwerk-field' . ($full ? ' bollwerk-field--full' : '') . ($disabled ? ' bollwerk-field--disabled' : '');

		// @mago-expect lint:no-unescaped-output
		echo
			'<div class="'
				. esc_attr($classes)
				. '"'
				. ('' !== $depends_id ? ' data-depends-on="' . esc_attr($depends_id) . '"' : '')
				. '>';

		echo '<div class="bollwerk-field__label">';
		echo '<label for="' . esc_attr($id) . '">' . esc_html($label) . '</label>';
		if (!empty($args['pro'])) {
			echo ' <span class="bollwerk-badge">PRO</span>';
		}
		if ('' !== $tip) {
			echo ' <span class="bollwerk-tip" data-tip="' . esc_attr($tip) . '">?</span>';
		}
		echo '</div>';

		echo '<div class="bollwerk-field__control">';
		$args['id'] = $id;
		call_user_func(array(self::class, $type . '_field'), $args);
		echo '</div>';

		echo '</div>';
	}

	/**
	 * DOM id of the field a `depends_on` settings path points at, for the
	 * client-side grey-out. '' when the path matches no field.
	 */
	private static function dependency_id($path) {
		if ('' === $path) {
			return '';
		}

		foreach (Schema::fields() as $field) {
			if (isset($field[4]['path']) && $field[4]['path'] === $path) {
				return $field[0] . '_' . $field[1];
			}
		}

		return '';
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
