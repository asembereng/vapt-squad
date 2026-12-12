// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
module example.com/payroll-api

go 1.22

require github.com/lib/pq v1.10.9

replace github.com/lib/pq => example.com/forks/pq v0.0.0-20240101000000-abcdef123456
