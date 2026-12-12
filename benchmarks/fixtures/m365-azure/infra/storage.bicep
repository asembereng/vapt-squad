// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'ministrydocs001'
  location: resourceGroup().location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: true
    minimumTlsVersion: 'TLS1_0'
    supportsHttpsTrafficOnly: false
  }
}
