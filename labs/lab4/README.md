# Лабораторна робота №4. Інтеграція із зовнішніми Web API та автоматизоване тестування Python-коду

## Варіант 11
* **Напрям відбору:** потрібна взаємодія користувача.
* **Умова відбору (`review`):** базова оцінка CVSS v3.1 `baseScore >= 6.0` та значення метрики `userInteraction == "REQUIRED"`.
* **Інакше:** якщо даних достатньо, але умова не виконується — `other`; якщо запис не знайдено — `not_found`; якщо статус `Rejected` — `rejected`; якщо відсутні статус, оцінка v3.1 або поле `userInteraction` — `insufficient_data`.

### Завантаження залежностей

залежності були завантажені за допомогою devenv
```nix
package = pkgs.python314.withPackages (ps: with ps; [
  fastapi
  uvicorn
  pydantic
  ruff
  pytest
]);
```
Для активаці devenv потрібно ввести:
```bash
❯ devenv shell
```

### Користування

Локальний режим
```bash
❯ python -m labs.lab4.main --cve CVE-2099-10001 --input labs/lab4/data/nvd_sample.json
```
Режим запиту до NVD CVE API 2.0
```bash
❯ python -m labs.lab4.main --cve CVE-2021-44228
```