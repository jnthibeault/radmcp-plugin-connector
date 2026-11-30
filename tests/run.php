<?php
define( 'ABSPATH', __DIR__ . '/' );

final class WP_Error {
	public function __construct( private string $code, private string $message ) {}
	public function get_error_code(): string { return $this->code; }
	public function get_error_message(): string { return $this->message; }
}

$GLOBALS['radmcp_test_actions'] = array();
$GLOBALS['radmcp_test_capabilities'] = array( 'read' => true, 'manage_options' => false );

function is_wp_error( $value ): bool { return $value instanceof WP_Error; }
function sanitize_key( $value ): string { return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $value ) ); }
function sanitize_text_field( $value ): string { return trim( strip_tags( (string) $value ) ); }
function plugin_basename( $value ): string { return basename( dirname( (string) $value ) ) . '/' . basename( (string) $value ); }
function add_action( $hook, $callback ): void { $GLOBALS['radmcp_test_actions'][ $hook ][] = $callback; }
function do_action( $hook, ...$arguments ): void { foreach ( $GLOBALS['radmcp_test_actions'][ $hook ] ?? array() as $callback ) { $callback( ...$arguments ); } }
function current_user_can( $capability ): bool { return ! empty( $GLOBALS['radmcp_test_capabilities'][ $capability ] ); }
function wp_http_validate_url( $value ): bool { return false !== filter_var( $value, FILTER_VALIDATE_URL ); }
function wp_parse_url( $value, $component = -1 ) { return parse_url( $value, $component ); }
function wp_json_encode( $value ) { return json_encode( $value ); }

require_once dirname( __DIR__ ) . '/src/Connector.php';

use RADGroup\RADMCP\Connector\Connector;

final class IntegrationRegistry {
	public array $integrations = array();
	public function register( array $integration ): bool { $this->integrations[ $integration['id'] ] = $integration; return true; }
}

final class ToolRegistry {
	public array $tools = array();
	public function register( string $name, string $product, array $definition, callable $handler, bool $mutation ): bool {
		$this->tools[ $name ] = compact( 'product', 'definition', 'handler', 'mutation' );
		return true;
	}
}

$failures = array();
$assert = static function ( bool $condition, string $message ) use ( &$failures ): void {
	if ( ! $condition ) { $failures[] = $message; }
};

$handler_called = false;
$result = Connector::register(
	array(
		'id' => 'test_plugin', 'plugin' => '/tmp/test-plugin/test-plugin.php', 'label' => 'Test Plugin', 'description' => 'Test integration.', 'version' => '1.0.0',
		'tools' => array(
			array(
				'name' => 'test_plugin_lookup', 'description' => 'Look up a test record.', 'capability' => 'read', 'mutation' => false,
				'input_schema' => array( 'type' => 'object', 'required' => array( 'id' ), 'properties' => array( 'id' => array( 'type' => 'integer', 'minimum' => 1 ) ) ),
				'handler' => static function ( array $arguments ) use ( &$handler_called ): array { $handler_called = true; return array( 'id' => $arguments['id'], 'api_key' => 'must-not-escape' ); },
			),
		),
	)
);
$assert( true === $result, 'Valid connector registration failed.' );

$integrations = new IntegrationRegistry();
do_action( 'radgroup_mcp_register_integrations', $integrations );
$assert( isset( $integrations->integrations['test_plugin'] ), 'Integration action did not register the plugin.' );
$assert( false === $integrations->integrations['test_plugin']['default_enabled'], 'External integrations must default to disabled.' );
$assert( false === $integrations->integrations['test_plugin']['default_mutations'], 'External integrations must default to read-only.' );

$default_result = Connector::register( array(
	'id' => 'default_plugin', 'plugin' => '/tmp/default-plugin/default-plugin.php', 'label' => 'Default Plugin',
	'default_enabled' => true, 'default_mutations' => true,
	'tools' => array( array(
		'name' => 'default_plugin_lookup', 'description' => 'Look up a default record.', 'capability' => 'read',
		'input_schema' => array( 'type' => 'object', 'properties' => array() ), 'handler' => static fn(): array => array(),
	) ),
) );
$assert( true === $default_result, 'Default-enabled connector registration failed.' );
$defaults = new IntegrationRegistry();
do_action( 'radgroup_mcp_register_integrations', $defaults );
$assert( true === $defaults->integrations['default_plugin']['default_enabled'], 'Default-enabled flag was lost.' );
$assert( true === $defaults->integrations['default_plugin']['default_mutations'], 'Product write default was lost.' );

$tools = new ToolRegistry();
$integrations->integrations['test_plugin']['register_tools']( $tools );
$assert( isset( $tools->tools['test_plugin_lookup'] ), 'Tool was not registered.' );
$tool = $tools->tools['test_plugin_lookup'];
$assert( false === $tool['mutation'], 'Read tool was marked as a mutation.' );
$assert( false === $tool['definition']['inputSchema']['additionalProperties'], 'Schemas must reject undeclared arguments.' );

$unknown = $tool['handler']( array( 'id' => 1, 'ignored' => true ) );
$assert( is_wp_error( $unknown ) && 'radmcp_connector_unknown_argument' === $unknown->get_error_code(), 'Unknown argument was not rejected.' );
$assert( false === $handler_called, 'Handler ran after invalid input.' );

$valid = $tool['handler']( array( 'id' => 7 ) );
$assert( 7 === ( $valid['id'] ?? null ), 'Valid input did not reach the handler.' );
$assert( '[REDACTED]' === ( $valid['api_key'] ?? null ), 'Secret-bearing output key was not redacted.' );

$GLOBALS['radmcp_test_capabilities']['read'] = false;
$forbidden = $tool['handler']( array( 'id' => 7 ) );
$assert( is_wp_error( $forbidden ) && 'radmcp_connector_forbidden' === $forbidden->get_error_code(), 'Capability gate did not block the handler.' );

$invalid_name = Connector::register(
	array(
		'id' => 'second_plugin', 'plugin' => '/tmp/second/second.php', 'label' => 'Second', 'description' => 'Second integration.',
		'tools' => array( array( 'name' => 'foreign_tool', 'description' => 'Invalid namespace.', 'capability' => 'read', 'handler' => static fn(): array => array() ) ),
	)
);
$assert( is_wp_error( $invalid_name ) && 'radmcp_connector_invalid_tool_name' === $invalid_name->get_error_code(), 'Cross-plugin tool namespace was accepted.' );

$many_tools = array();
for ( $index = 0; $index < 101; $index++ ) {
	$many_tools[] = array( 'name' => 'large_plugin_tool_' . $index, 'description' => 'Read a record.', 'capability' => 'read', 'handler' => static fn(): array => array() );
}
$many_result = Connector::register( array( 'id' => 'large_plugin', 'plugin' => '/tmp/large/large.php', 'label' => 'Large', 'tools' => $many_tools ) );
$assert( true === $many_result, 'A workspace with more than 100 tools was rejected.' );

if ( $failures ) {
	fwrite( STDERR, implode( "\n", $failures ) . "\n" );
	exit( 1 );
}

echo "RADMCP Plugin Connector checks passed.\n";
