# Gestor de peers WireGuard

Herramienta de línea de comandos en Python 3 para administrar peers de una interfaz WireGuard `wg0` existente en Linux. Utiliza únicamente la biblioteca estándar de Python y el comando oficial `wg`. Use `wg_manager_es.py` para mensajes en español o `wg_manager.py` para mensajes en inglés.

[English documentation](README.md)

## Funciones

- `list`: muestra usuarios administrados y peers existentes no administrados.
- `pool`: muestra subredes, direcciones reservadas, disponibles y sugeridas.
- `add`: crea un peer, genera sus claves y su perfil de cliente, y aplica el cambio sin bajar la interfaz.
- `update`: modifica nombre, descripción o fecha de expiración sin cambiar las claves.
- `delete`: revoca un peer administrado después de solicitar confirmación.
- `expire`: revoca peers administrados vencidos; puede ejecutarse desde una tarea programada configurada por separado.

## Requisitos y comportamiento

Ejecutar como root en Linux con Python 3 y herramientas de WireGuard instaladas. Se espera que `/etc/wireguard/wg0.conf` describa `wg0`, con exactamente una dirección IPv4 y una IPv6 en la interfaz. El programa conserva los peers existentes no administrados y reserva sus direcciones, pero no los importa ni los administra. Comprueba que los peers activos coincidan con los persistentes y rechaza `SaveConfig = true`.

El registro JSON, los perfiles generados y los respaldos se guardan en `/var/lib/wg-manager` con permisos restrictivos. Los respaldos contienen la configuración privada del servidor y los perfiles contienen claves privadas de clientes: mantenerlos confidenciales y transferir los perfiles por un canal seguro. La herramienta no configura enrutamiento, reenvío, firewall, NAT, infraestructura DNS ni cron; esos componentes deben estar configurados y validados por separado.

Los cambios de peers se aplican a la interfaz activa y se guardan en `wg0.conf`. Se generan respaldos antes de cambiar peers; ante errores controlados se intenta restaurar la configuración y el estado anterior. Una interrupción abrupta o cambios externos pueden producir discrepancias; revisar y recuperar los respaldos antes de continuar. El bloqueo solo coordina instancias de esta herramienta.

## Ejemplos

Sustituya `vpn.example.com:443` y los DNS por valores apropiados para su servidor. Son ejemplos, no configuraciones listas para usar.

```sh
sudo python3 wg_manager_es.py list
sudo python3 wg_manager_es.py pool
sudo python3 wg_manager_es.py add telefono --endpoint vpn.example.com:443 --dns 1.1.1.1,2606:4700:4700::1111 --description 'Teléfono de ejemplo' --expires 2030-12-31
sudo python3 wg_manager_es.py update telefono --name telefono-nuevo --description 'Descripción actualizada' --expires 2031-06-30
sudo python3 wg_manager_es.py update telefono-nuevo --expires ''
sudo python3 wg_manager_es.py delete telefono-nuevo
sudo python3 wg_manager_es.py expire
```

`add` y `delete` piden confirmación; escriba `s`, `si` o `sí` en la versión española. En la versión inglesa, use `y` o `yes`. `expire` no es interactivo y revoca a todos los usuarios administrados cuya fecha de expiración sea anterior a la fecha UTC actual. La fecha indicada es válida hasta el final de ese día UTC. La revocación solo ocurre cuando se ejecuta `expire`; el programa no instala una tarea programada. `active` significa habilitado, no necesariamente conectado. Eliminar un perfil local no borra las copias ya entregadas al cliente.
