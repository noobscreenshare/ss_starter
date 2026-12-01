мой сс стартер) хеши сверяет все такое)


команда для цмд

```cmd
powershell.exe -NoProfile -STA -Command "& ([scriptblock]::Create((irm -UseBasicParsing -EA Stop 'https://raw.githubusercontent.com/noobscreenshare/ss_starter/main/ss_starter.ps1').TrimStart([char]0xFEFF)))"
```
