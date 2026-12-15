# Email validation for Laravel for Go

Go port of `egulias/email-validator` 4.0.5 with RFC parsing, pluggable DNS checks, Unicode 16.0.0 UTS #39 spoof detection, and Laravel's `email` validation rule.

Use the root package `github.com/bowerbird-si/laravel-go-email-validation` in any Go program, or import `github.com/bowerbird-si/laravel-go-email-validation/laravelemail` to attach Laravel's `email:rfc,strict,dns,spoof,filter,filter_unicode` modes to form fields.

| If you want to... | Read |
| --- | --- |
| Install the module and validate your first address or form | [Getting started](getting-started.md) |
| Choose between RFC, strict, Message-ID, DNS, spoof, filter, and composite strategies | [Validation strategies](strategies.md) |
| Configure `laravelemail.Rule`, `FromSpec`, and application defaults | [Laravel validation rule](laravel-rule.md) |
| Copy complete recipes for forms, homograph checks, and testing | [Cookbook](cookbook.md) |
| Move from PHP `egulias/email-validator` or Laravel's `email:...` rule | [Migrating from PHP](migrating-from-php.md) |
| Diagnose unexpected rejections, DNS failures, or warnings | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, parser limits, and DNS/homograph hardening | [Security](security.md) |

Community package, not affiliated with Laravel.
