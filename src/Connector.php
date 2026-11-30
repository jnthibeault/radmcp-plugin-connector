<?php
/**
 * Secure RADMCP integration connector.
 *
 * @package RADMCP_Plugin_Connector
 */

namespace RADGroup\RADMCP\Connector;

use Throwable;
use WP_Error;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once __DIR__ . '/Security.php';

final class Connector {
	public const VERSION = '1.1.0';

	/** @var array<string,bool> */
	private static array $registered = array();

	/**
	 * Register one plugin and its tools with RADMCP.
	 *
	 * @return true|WP_Error
	 */
	public static function register( array $config ) {
		$validated = self::validate_config( $config );
		if ( is_wp_error( $validated ) ) {
			return $validated;
		}
		$config = $validated;
		if ( isset( self::$registered[ $config['id'] ] ) ) {
			return new WP_Error( 'radmcp_connector_duplicate_plugin', 'This RADMCP plugin ID is already registered.' );
		}
		self::$registered[ $config['id'] ] = true;

		add_action(
			'radgroup_mcp_register_integrations',
			static function ( $integrations ) use ( $config ): void {
				if ( ! is_object( $integrations ) || ! is_callable( array( $integrations, 'register' ) ) ) {
					return;
				}
				$integrations->register(
					array(
						'id'              => $config['id'],
						'plugin'          => $config['plugin'],
						'label'           => $config['label'],
						'description'     => $config['description'],
						'version'         => $config['version'],
						'default_enabled' => $config['default_enabled'],
						'default_mutations' => $config['default_mutations'],
						'source'          => 'connector',
						'register_tools'  => static function ( $registry ) use ( $config ): void {
							if ( ! is_object( $registry ) || ! is_callable( array( $registry, 'register' ) ) ) {
								return;
							}
							foreach ( $config['tools'] as $tool ) {
								self::register_tool( $registry, $config['id'], $tool );
							}
						},
					)
				);
			},
			10,
			1
		);
		return true;
	}

	private static function register_tool( $registry, string $plugin_id, array $tool ): void {
		$handler = $tool['handler'];
		$schema = $tool['input_schema'];
		$capability = $tool['capability'];
		$registry->register(
			$tool['name'],
			$plugin_id,
			array(
				'description' => $tool['description'],
				'inputSchema' => $schema,
				'annotations' => $tool['annotations'],
			),
			static function ( array $arguments ) use ( $handler, $schema, $capability ) {
				if ( ! current_user_can( $capability ) ) {
					return new WP_Error( 'radmcp_connector_forbidden', 'The current WordPress user cannot use this tool.' );
				}
				$valid = Security::validate_arguments( $arguments, $schema );
				if ( is_wp_error( $valid ) ) {
					return $valid;
				}
				try {
					$result = call_user_func( $handler, $arguments );
				} catch ( Throwable $throwable ) {
					do_action( 'radmcp_connector_handler_error', $throwable );
					return new WP_Error( 'radmcp_connector_handler_failed', 'The tool could not complete safely.' );
				}
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				if ( is_object( $result ) || is_resource( $result ) ) {
					return new WP_Error( 'radmcp_connector_invalid_output', 'The tool returned an unsupported result type.' );
				}
				$result = Security::redact( $result );
				$encoded = wp_json_encode( $result );
				if ( false === $encoded || strlen( $encoded ) > Security::MAX_OUTPUT_BYTES ) {
					return new WP_Error( 'radmcp_connector_output_too_large', 'The tool result exceeds the connector safety limit.' );
				}
				return $result;
			},
			$tool['mutation']
		);
	}

	/** @return array|WP_Error */
	private static function validate_config( array $config ) {
		$id = sanitize_key( $config['id'] ?? '' );
		if ( '' === $id || $id !== ( $config['id'] ?? '' ) || ! preg_match( '/^[a-z][a-z0-9_]{2,47}$/', $id ) ) {
			return new WP_Error( 'radmcp_connector_invalid_plugin_id', 'Plugin ID must be 3-48 lowercase letters, numbers, or underscores and begin with a letter.' );
		}
		$plugin = isset( $config['plugin'] ) && is_string( $config['plugin'] ) ? plugin_basename( $config['plugin'] ) : '';
		$label = sanitize_text_field( $config['label'] ?? '' );
		$description = sanitize_text_field( $config['description'] ?? '' );
		if ( '' === $plugin || '' === $label || strlen( $label ) > 100 || strlen( $description ) > 500 ) {
			return new WP_Error( 'radmcp_connector_invalid_plugin', 'Plugin basename, label, and a bounded description are required.' );
		}
		$tools = $config['tools'] ?? null;
		if ( ! is_array( $tools ) || array() === $tools || count( $tools ) > 100 ) {
			return new WP_Error( 'radmcp_connector_invalid_tools', 'Provide between 1 and 100 RADMCP tools.' );
		}
		$names = array();
		foreach ( $tools as $index => &$tool ) {
			if ( ! is_array( $tool ) ) {
				return new WP_Error( 'radmcp_connector_invalid_tool', 'Every RADMCP tool must be an array.' );
			}
			$name = sanitize_key( $tool['name'] ?? '' );
			if ( $name !== ( $tool['name'] ?? '' ) || ! preg_match( '/^' . preg_quote( $id, '/' ) . '_[a-z0-9_]{1,63}$/', $name ) || isset( $names[ $name ] ) ) {
				return new WP_Error( 'radmcp_connector_invalid_tool_name', 'Tool names must be unique, lowercase, and prefixed with the plugin ID.' );
			}
			$names[ $name ] = true;
			$tool['name'] = $name;
			$tool['description'] = sanitize_text_field( $tool['description'] ?? '' );
			$tool['capability'] = sanitize_key( $tool['capability'] ?? '' );
			if ( '' === $tool['description'] || strlen( $tool['description'] ) > 500 || '' === $tool['capability'] || ! is_callable( $tool['handler'] ?? null ) ) {
				return new WP_Error( 'radmcp_connector_invalid_tool', 'Each tool requires a bounded description, WordPress capability, and callable handler.' );
			}
			$schema = isset( $tool['input_schema'] ) && is_array( $tool['input_schema'] ) ? $tool['input_schema'] : array( 'type' => 'object', 'properties' => array() );
			if ( 'object' !== ( $schema['type'] ?? null ) || ! isset( $schema['properties'] ) || ! is_array( $schema['properties'] ) ) {
				return new WP_Error( 'radmcp_connector_invalid_schema', 'Each tool input schema must describe a JSON object.' );
			}
			$schema['additionalProperties'] = false;
			$tool['input_schema'] = $schema;
			$tool['mutation'] = ! empty( $tool['mutation'] );
			$tool['annotations'] = array_merge(
				isset( $tool['annotations'] ) && is_array( $tool['annotations'] ) ? $tool['annotations'] : array(),
				array(
					'readOnlyHint'    => ! $tool['mutation'],
					'destructiveHint' => $tool['mutation'],
					'idempotentHint'  => ! $tool['mutation'],
					'openWorldHint'   => false,
				)
			);
		}
		unset( $tool );
		return array(
			'id'          => $id,
			'plugin'      => $plugin,
			'label'       => $label,
			'description' => $description,
			'version'     => isset( $config['version'] ) && is_scalar( $config['version'] ) ? sanitize_text_field( (string) $config['version'] ) : null,
			'default_enabled' => ! empty( $config['default_enabled'] ),
			'default_mutations' => ! empty( $config['default_mutations'] ),
			'tools'       => array_values( $tools ),
		);
	}
}
