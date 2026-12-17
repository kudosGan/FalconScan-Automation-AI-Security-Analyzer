# Panda Test Azure - RISKY example. Made up for testing Falcon Scan; every value is fake.
# It shows the CIS Microsoft Azure Foundations recommendations a Terraform file can reveal.
resource "azurerm_storage_account" "panda_test" {
  name                            = "pandateststore"
  https_traffic_only_enabled      = false
  min_tls_version                 = "TLS1_0"
  allow_nested_items_to_be_public = true
  shared_access_key_enabled       = true
  network_rules {
    default_action = "Allow"
  }
}

resource "azurerm_mssql_server" "panda_test" {
  name = "panda-test-sql"
}

resource "azurerm_mssql_firewall_rule" "panda_test_all" {
  name             = "everyone"
  server_id        = azurerm_mssql_server.panda_test.id
  start_ip_address = "0.0.0.0"
  end_ip_address   = "255.255.255.255"
}

resource "azurerm_key_vault" "panda_test" {
  name = "panda-test-vault"
}

resource "azurerm_key_vault_secret" "panda_test" {
  name         = "panda-test-secret"
  value        = var.panda_test_secret
  key_vault_id = azurerm_key_vault.panda_test.id
}

resource "azurerm_security_center_subscription_pricing" "panda_test_vms" {
  tier          = "Free"
  resource_type = "VirtualMachines"
}

resource "azurerm_network_security_group" "panda_test" {
  name = "panda-test-nsg"
  security_rule {
    name                       = "rdp"
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    destination_port_range     = "3389"
    source_address_prefix      = "*"
  }
}

resource "azurerm_linux_web_app" "panda_test" {
  name       = "panda-test-web"
  https_only = false
  site_config {
    ftps_state               = "AllAllowed"
    remote_debugging_enabled = true
  }
}

resource "azurerm_windows_virtual_machine" "panda_test" {
  name                     = "panda-test-vm"
  enable_automatic_updates = false
}
