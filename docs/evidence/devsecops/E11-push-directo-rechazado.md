# E11: rechazo de push directo a dev

Prueba realizada desde la terminal de VS Code con la cuenta DianyGuerra. El commit de demostración era vacío y se preparó con la identidad de la ESPE, sin modificar archivos.

GitHub rechazó el push al repositorio `LeonelTQL/SecureChatGMMT`, rama `dev`, con el error `GH013: Repository rule violations found for refs/heads/dev`. El mensaje indicó que los cambios deben realizarse mediante un pull request y que se requiere el check `DevSecOps / dev`.

Antes y después del intento, `dev` apuntaba a `f09a23d507a8927df8435a0cf18ae94aaaa8295e`. El commit de prueba no se integró en la rama.

La regla aplicable puede consultarse en [SecureChat DevSecOps - dev](https://github.com/LeonelTQL/SecureChatGMMT/rules/29508140). El rechazo ocurrió antes de crear un pull request o ejecutar Actions; esta página documenta el resultado observado en la terminal.
