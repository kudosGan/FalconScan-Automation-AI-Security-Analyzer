// Panda Test Bicep - RISKY example. Made up for testing Falcon Scan; every value is fake.
resource store 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'pandatestbicep'
  properties: {
    supportsHttpsTrafficOnly: false
    minimumTlsVersion: 'TLS1_0'
    allowBlobPublicAccess: true
    allowSharedKeyAccess: true
    networkAcls: {
      defaultAction: 'Allow'
    }
  }
}

resource vault 'Microsoft.KeyVault/vaults@2023-02-01' = {
  name: 'panda-test-bicep-kv'
  properties: {
    enableSoftDelete: true
  }
}

resource web 'Microsoft.Web/sites/config@2022-09-01' = {
  name: 'panda-test-bicep-web/web'
  properties: {
    ftpsState: 'AllAllowed'
    remoteDebuggingEnabled: true
  }
}
