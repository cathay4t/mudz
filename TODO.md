# TODO

- DoH HTTP status handling follow-up (RFC 8484 section 4.2.1): `401` is
  permanent today. If authentication is ever added, retry once with the
  same server after refreshing credentials. See `DohAttemptError` in
  `src/lib/doh.rs`.
