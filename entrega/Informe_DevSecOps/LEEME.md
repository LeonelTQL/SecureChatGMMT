# Informe técnico DevSecOps de SecureChatGMMT

- `Informe_DevSecOps_SecureChat.pdf` contiene el informe compilado.
- `main.tex` e `informe.tex` contienen la portada, el diseño y el texto editable.
- `figures/` contiene los logotipos, las fuentes Mermaid, sus renderizados y las capturas de evidencia de GitHub.
- `evidencias/` contiene reportes originales de VulnMiner, registros verificados de GitHub y confirmaciones de Slack. La carpeta `local/` conserva las pruebas que se ejecutaron fuera de GitHub.
- `implementacion/SecureChatGMMT-anexos.zip` contiene el modelo, los workflows, las políticas como código y la documentación tomada de `main` en el commit `17d5f07`.

Para recompilar, abre `main.tex` en Overleaf o ejecuta desde esta carpeta dos veces:

```powershell
pdflatex -interaction=nonstopmode -halt-on-error -file-line-error -jobname=Informe_DevSecOps_SecureChat main.tex
```

GitHub conserva los enlaces de artefactos durante el plazo de retención del workflow. Las copias incluidas en `evidencias/` se pueden consultar sin depender de ese plazo.
