# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
$clientId = "11111111-2222-3333-4444-555555555555"
$clientSecret = "hr-sync-client-secret-not-real-0001"
$tenant = "ministry.onmicrosoft.com"
Connect-MgGraph -TenantId $tenant -ClientSecretCredential (New-Object PSCredential($clientId, (ConvertTo-SecureString $clientSecret -AsPlainText -Force)))
