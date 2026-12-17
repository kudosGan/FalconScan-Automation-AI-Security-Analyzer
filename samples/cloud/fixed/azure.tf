# Panda Test Azure - FIXED example. Made up for testing Falcon Scan; every value is fake.
resource "azurerm_storage_account" "panda_test" {
  name                            = "pandateststore"
  https_traffic_only_enabled      = true
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false
  network_rules {
    default_action = "Deny"
  }
}

resource "azurerm_mssql_server" "panda_test" {
  name = "panda-test-sql"
}

resource "azurerm_mssql_server_extended_auditing_policy" "panda_test" {
  server_id = azurerm_mssql_server.panda_test.id
}

resource "azurerm_key_vault" "panda_test" {
  name                     = "panda-test-vault"
  purge_protection_enabled = true
}

resource "azurerm_key_vault_secret" "panda_test" {
  name            = "panda-test-secret"
  value           = var.panda_test_secret
  key_vault_id    = azurerm_key_vault.panda_test.id
  expiration_date = "2027-12-31T00:00:00Z"
}

resource "azurerm_security_center_subscription_pricing" "panda_test_vms" {
  tier          = "Standard"
  resource_type = "VirtualMachines"
}

resource "azurerm_network_security_group" "panda_test" {
  name = "panda-test-nsg"
}

resource "azurerm_network_watcher_flow_log" "panda_test" {
  network_security_group_id = azurerm_network_security_group.panda_test.id
}

resource "azurerm_linux_web_app" "panda_test" {
  name       = "panda-test-web"
  https_only = true
  site_config {
    ftps_state               = "Disabled"
    remote_debugging_enabled = false
    minimum_tls_version      = "1.2"
  }
}

resource "azurerm_windows_virtual_machine" "panda_test" {
  name                     = "panda-test-vm"
  enable_automatic_updates = true
}
