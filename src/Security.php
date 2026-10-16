<?php
/**
 * Security helpers for RADMCP connector integrations.
 *
 * @package RADMCP_Plugin_Connector
 */

namespace RADGroup\RADMCP\Connector;

use WP_Error;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Security {
	public const MAX_DEPTH = 8;
	public const MAX_NODES = 1000;
	public const MAX_STRING_BYTES = 32768;
	public const MAX_OUTPUT_BYTES = 1048576;

	/** @return true|WP_Error */
	public static function validate_arguments( array $arguments, array $schema ) {
		$nodes = 0;
		$bounded = self::validate_bounds( $arguments, 0, $nodes );
		if ( is_wp_error( $bounded ) ) {
			return $bounded;
		}
		return self::validate_schema( $arguments, $schema, '$' );
	}

	/** @return true|WP_Error */
	private static function validate_bounds( $value, int $depth, int &$nodes ) {
		++$nodes;
		if ( $depth > self::MAX_DEPTH || $nodes > self::MAX_NODES ) {
			return new WP_Error( 'radmcp_connector_payload_too_complex', 'Tool arguments exceed the connector safety limits.' );
		}
		if ( is_string( $value ) && strlen( $value ) > self::MAX_STRING_BYTES ) {
			return new WP_Error( 'radmcp_connector_string_too_long', 'A tool argument exceeds the connector string limit.' );
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $child ) {
				$result = self::validate_bounds( $child, $depth + 1, $nodes );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
			}
		}
		return true;
	}

	/** @return true|WP_Error */
	private static function validate_schema( $value, array $schema, string $path ) {
		$type = $schema['type'] ?? null;
		if ( is_array( $type ) ) {
			$valid = false;
			foreach ( $type as $candidate ) {
				if ( true === self::validate_schema( $value, array_merge( $schema, array( 'type' => $candidate ) ), $path ) ) {
					$valid = true;
					break;
				}
			}
			if ( ! $valid ) {
				return new WP_Error( 'radmcp_connector_invalid_type', 'Tool argument type is invalid at ' . $path . '.' );
			}
		} elseif ( is_string( $type ) && ! self::matches_type( $value, $type ) ) {
			return new WP_Error( 'radmcp_connector_invalid_type', 'Tool argument type is invalid at ' . $path . '.' );
		}

		if ( isset( $schema['enum'] ) && is_array( $schema['enum'] ) && ! in_array( $value, $schema['enum'], true ) ) {
			return new WP_Error( 'radmcp_connector_invalid_enum', 'Tool argument is not an allowed value at ' . $path . '.' );
		}

		if ( is_string( $value ) ) {
			$length = function_exists( 'mb_strlen' ) ? mb_strlen( $value ) : strlen( $value );
			if ( isset( $schema['minLength'] ) && $length < (int) $schema['minLength'] ) {
				return new WP_Error( 'radmcp_connector_string_too_short', 'Tool argument is too short at ' . $path . '.' );
			}
			if ( isset( $schema['maxLength'] ) && $length > min( self::MAX_STRING_BYTES, (int) $schema['maxLength'] ) ) {
				return new WP_Error( 'radmcp_connector_string_too_long', 'Tool argument is too long at ' . $path . '.' );
			}
			if ( 'uri' === ( $schema['format'] ?? '' ) && ( ! wp_http_validate_url( $value ) || ! in_array( strtolower( (string) wp_parse_url( $value, PHP_URL_SCHEME ) ), array( 'http', 'https' ), true ) ) ) {
				return new WP_Error( 'radmcp_connector_invalid_uri', 'Tool argument must be an HTTP(S) URL at ' . $path . '.' );
			}
		}

		if ( is_int( $value ) || is_float( $value ) ) {
			if ( isset( $schema['minimum'] ) && $value < $schema['minimum'] ) {
				return new WP_Error( 'radmcp_connector_number_too_small', 'Tool argument is below the minimum at ' . $path . '.' );
			}
			if ( isset( $schema['maximum'] ) && $value > $schema['maximum'] ) {
				return new WP_Error( 'radmcp_connector_number_too_large', 'Tool argument exceeds the maximum at ' . $path . '.' );
			}
		}

		if ( is_array( $value ) && 'object' === $type ) {
			$properties = isset( $schema['properties'] ) && is_array( $schema['properties'] ) ? $schema['properties'] : array();
			foreach ( (array) ( $schema['required'] ?? array() ) as $required ) {
				if ( ! is_string( $required ) || ! array_key_exists( $required, $value ) ) {
					return new WP_Error( 'radmcp_connector_required_argument', 'A required tool argument is missing at ' . $path . '.' );
				}
			}
			foreach ( $value as $key => $child ) {
				if ( ! is_string( $key ) || ! array_key_exists( $key, $properties ) ) {
					if ( false === ( $schema['additionalProperties'] ?? false ) ) {
						return new WP_Error( 'radmcp_connector_unknown_argument', 'Unknown tool argument at ' . $path . '.' );
					}
					continue;
				}
				$result = self::validate_schema( $child, is_array( $properties[ $key ] ) ? $properties[ $key ] : array(), $path . '.' . $key );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
			}
		}

		if ( is_array( $value ) && 'array' === $type ) {
			if ( isset( $schema['maxItems'] ) && count( $value ) > (int) $schema['maxItems'] ) {
				return new WP_Error( 'radmcp_connector_array_too_large', 'Tool argument has too many items at ' . $path . '.' );
			}
			$items = isset( $schema['items'] ) && is_array( $schema['items'] ) ? $schema['items'] : array();
			foreach ( $value as $index => $child ) {
				$result = self::validate_schema( $child, $items, $path . '[' . $index . ']' );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
			}
		}

		return true;
	}

	private static function matches_type( $value, string $type ): bool {
		return match ( $type ) {
			'object'  => is_array( $value ) && ( array() === $value || ! array_is_list( $value ) ),
			'array'   => is_array( $value ) && array_is_list( $value ),
			'string'  => is_string( $value ),
			'integer' => is_int( $value ),
			'number'  => is_int( $value ) || is_float( $value ),
			'boolean' => is_bool( $value ),
			'null'    => null === $value,
			default   => false,
		};
	}

	public static function redact( $value, string $key = '' ) {
		if ( preg_match( '/(?:pass(?:word)?|secret|token|api.?key|credential|authorization|cookie|private.?key)/i', $key ) ) {
			return '[REDACTED]';
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $child_key => &$child ) {
				$child = self::redact( $child, (string) $child_key );
			}
			unset( $child );
		}
		return $value;
	}
}
