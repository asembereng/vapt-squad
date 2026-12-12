// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'ministry-kv'
  location: resourceGroup().location
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableSoftDelete: false
    enablePurgeProtection: false
    networkAcls: { defaultAction: 'Allow', bypass: 'AzureServices' }
    accessPolicies: []
  }
}
