// Panda Test Bicep - FIXED example. Made up for testing Falcon Scan; every value is fake.
resource store 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'pandatestbicep'
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    networkAcls: {
      defaultAction: 'Deny'
    }
  }
}

resource vault 'Microsoft.KeyVault/vaults@2023-02-01' = {
  name: 'panda-test-bicep-kv'
  properties: {
    enableSoftDelete: true
    enablePurgeProtection: true
  }
}

resource web 'Microsoft.Web/sites/config@2022-09-01' = {
  name: 'panda-test-bicep-web/web'
  properties: {
    ftpsState: 'FtpsOnly'
    remoteDebuggingEnabled: false
  }
}
