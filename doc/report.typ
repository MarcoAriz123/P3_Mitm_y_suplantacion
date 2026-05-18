#set document(
  title: "Práctica 3: MITM y suplantación",
  author: "Alumno",
)

#set page(
  paper: "a4",
  margin: (x: 2.2cm, y: 2.5cm),
  numbering: "1",
  number-align: center,
)

#set text(font: "New Computer Modern", size: 11pt, lang: "es")
#set par(justify: true, leading: 0.7em, first-line-indent: 1em)
#set heading(numbering: "1.1.")
#show heading.where(level: 1): it => [
  #set text(size: 16pt, weight: "bold")
  #v(0.4em)
  #it
  #v(0.3em)
]
#show heading.where(level: 2): it => [
  #set text(size: 13pt, weight: "bold")
  #v(0.2em)
  #it
]
#show raw.where(block: true): it => block(
  fill: rgb("#f5f5f5"),
  inset: 8pt,
  radius: 4pt,
  width: 100%,
  it,
)

// Portada
#align(center)[
  #v(2cm)
  #text(size: 14pt)[Técnicas de Hacking]
  #v(0.4cm)
  #text(size: 22pt, weight: "bold")[Práctica 3 \ MITM y Suplantación]
  #v(0.6cm)
  #text(size: 12pt, style: "italic")[
    Detección por firmas de ARP Spoofing y anomalías DNS \
    en un escenario virtual con Docker
  ]
  #v(2.5cm)
  #text(size: 12pt)[Universidad Europea de Madrid]
  #v(0.3cm)
  #text(size: 11pt)[Curso 2025 / 2026]
  #v(1cm)
]

#pagebreak()

// ----------------- Resumen --------------------------------------------------
#heading(numbering: none)[Resumen]
En esta práctica se construye un pequeño laboratorio de red, totalmente
contenido en una máquina virtual, en el que se simulan dos ataques clásicos
contra las comunicaciones: por un lado, un atacante intenta colocarse "en
medio" de las conversaciones de la víctima en su red local; por otro, un
atacante envía muchísimas preguntas a un servicio de nombres con la esperanza
de obtener información o de envenenar su memoria. Frente a ambos, se han
diseñado dos sistemas de vigilancia automática que avisan en pantalla cuando
observan patrones sospechosos: cambios extraños en la libreta de direcciones
de la red local o ráfagas de consultas a nombres que no existen. Los
resultados muestran que con reglas sencillas, ejecutadas sobre el tráfico,
es posible detectar ambos comportamientos en cuestión de segundos, lo que
sirve como primera barrera de defensa antes de que el ataque produzca daño
real.

#v(0.5cm)

// ----------------- Índice ---------------------------------------------------
#heading(numbering: none)[Índice]
#outline(title: none, indent: auto)

#pagebreak()

// ----------------- Introducción ---------------------------------------------
= Introducción

Los ataques de _Man-in-the-Middle_ (MITM) sobre Capa 2 y las técnicas de
manipulación o reconocimiento de la infraestructura DNS continúan siendo dos
de las amenazas más extendidas en redes corporativas, hasta el punto de que
el envenenamiento ARP forma parte de prácticamente todo manual de pruebas de
intrusión interna #cite(<tripunitara1999arp>). Del mismo modo, las debilidades
del protocolo DNS expuestas por Kaminsky en 2008 #cite(<kaminsky2008>) siguen
motivando contramedidas en los resolutores modernos #cite(<rfc5452>).

Esta práctica plantea la construcción de un sistema de detección por firmas
(_signature-based IDS_) para ambas familias de ataque. El laboratorio se
despliega íntegramente con Docker Compose #cite(<docker>) y todo el tráfico
malicioso queda confinado a redes virtuales aisladas, cumpliendo el aviso
ético del enunciado. Como herramientas se utilizan _bettercap_
#cite(<bettercap>) para el envenenamiento ARP, _Scapy_ #cite(<scapy>) para
la captura, el análisis y la generación de paquetes, y _dnsmasq_
#cite(<dnsmasq>) para los roles de servidor y resolutor DNS.

El objetivo es doble: por un lado, demostrar que los protocolos ARP
#cite(<rfc826>) y DNS #cite(<rfc1035>) presentan, por su propio diseño,
puntos débiles que un atacante en la misma red puede explotar; por otro,
mostrar que esos mismos puntos débiles dejan trazas observables y, por tanto,
detectables mediante reglas relativamente simples.

La estructura del repositorio entregado se muestra en la Figura 1: separa
la documentación (`doc/`) del código (`src/`), con un sub-escenario por cada
parte de la práctica.

#figure(
  image("images/01_estructura.png", width: 70%),
  caption: [Estructura final del directorio `P3_Mitm_y_suplantacion` dentro del repositorio.],
) <fig:estructura>

// ----------------- Desarrollo -----------------------------------------------
= Desarrollo

== Parte 1: detección de envenenamiento ARP

=== Escenario de red

Se ha diseñado una topología que reproduce el caso clásico de un MITM en una
LAN. La red `lan` (10.0.0.0/24) contiene la víctima, el atacante y un nodo
que ejerce de _router_ de salida hacia la red externa `wan`
(192.168.200.0/24), donde se ubica un servidor web Nginx. Esta separación es
relevante: el atacante busca interceptar el tráfico que la víctima envía
hacia el exterior y, para ello, se hará pasar por el _gateway_ 10.0.0.2.

#figure(
  table(
    columns: (auto, auto, auto),
    inset: 6pt,
    align: (left, left, left),
    [*Nodo*], [*Red*], [*IP*],
    [`victim`], [lan], [10.0.0.10],
    [`attacker`], [lan], [10.0.0.20],
    [`router`], [lan / wan], [10.0.0.2 / 192.168.200.2],
    [`webserver`], [wan], [192.168.200.10],
  ),
  caption: [Direccionamiento del escenario ARP],
) <tab:topo-arp>

El router se levanta con `net.ipv4.ip_forward=1` y una regla
`iptables MASQUERADE` para reenviar y enmascarar el tráfico entre `lan` y
`wan`, simulando un encaminador real. Tras `docker compose up`, los cuatro
contenedores se inician correctamente, como se aprecia en la Figura 2.

#figure(
  image("images/02_arp_docker_ps.png", width: 95%),
  caption: [Contenedores del escenario ARP en ejecución (`docker compose ps`).],
) <fig:arp-ps>

=== Estado inicial de la red

Antes de lanzar ningún ataque se consulta la tabla ARP de la víctima
(Figura 3) para fijar la asociación legítima IP$arrow$MAC del router. Esta
foto previa es importante porque permite comparar contra la tabla envenenada
una vez ejecutado el ataque.

#figure(
  image("images/03_arp_tabla_inicial.png", width: 95%),
  caption: [Tabla ARP de la víctima ANTES del ataque: MAC legítima del router 10.0.0.2.],
) <fig:arp-pre>

=== Detector `alert_arpspoof`

La función de detección, escrita en Scapy y ejecutada dentro del contenedor
víctima, escucha en `eth0` con filtro BPF `arp`. Combina cuatro firmas
complementarias:

+ *Respuestas ARP no solicitadas*: si llega una `ARP reply` (op=2) sin que
  exista una `ARP request` previa registrada con la pareja `(psrc, pdst)`,
  se marca como sospechosa.
+ *Inconsistencia IP$arrow$MAC*: se mantiene una tabla de asociaciones
  aprendidas. Cualquier cambio posterior dispara la alerta principal.
+ *Ráfagas*: se contabilizan las `ARP reply` por IP en una ventana
  deslizante; superado el umbral, se reporta.
+ *Discordancia Ethernet / ARP*: se compara la MAC de origen de la trama
  con la MAC declarada dentro del campo ARP.

Al arrancar el detector (Figura 4) la consola queda en espera, lista para
procesar paquetes.

#figure(
  image("images/04_arp_detector_iniciado.png", width: 95%),
  caption: [Detector `alert_arpspoof.py` en ejecución, esperando tráfico ARP.],
) <fig:arp-det>

=== Ataque con bettercap

Desde el contenedor atacante se invoca _bettercap_ con la interfaz `eth0` y
se activan los módulos `arp.spoof` (modo _full duplex_, para envenenar a la
vez la tabla de la víctima y la del router) y `net.sniff`. Los comandos
ejecutados se observan en la Figura 5.

#figure(
  image("images/05_arp_bettercap_comandos.png", width: 95%),
  caption: [Configuración y arranque de `arp.spoof` en bettercap.],
) <fig:bettercap>

=== Detección en tiempo real

En cuanto bettercap empieza a emitir respuestas ARP falsificadas, el
detector las identifica casi instantáneamente. La Figura 6 muestra el
disparo simultáneo de las firmas 1, 2 y 3.

#figure(
  image("images/06_arp_alertas.png", width: 95%),
  caption: [Alertas del detector: respuesta no solicitada, cambio IP/MAC y ráfaga.],
) <fig:arp-alertas>

=== Evidencia del envenenamiento

Una nueva consulta a la tabla ARP de la víctima (Figura 7) confirma que la
MAC asociada al router (10.0.0.2) coincide ahora con la del atacante
(10.0.0.20). El MITM está en pie y, sin el detector, la víctima no tendría
manera de notarlo.

#figure(
  image("images/07_arp_tabla_envenenada.png", width: 95%),
  caption: [Tabla ARP envenenada: el router y el atacante comparten MAC.],
) <fig:arp-post>

== Parte 2: detección de anomalías y suplantación DNS

=== Escenario de red

El segundo laboratorio define la red `dnsnet` (172.20.0.0/24) con tres
contenedores: un *servidor DNS* autoritativo para la zona `example.lab`, un
*resolutor* recursivo que reenvía a dicho servidor, y un *atacante* que
generará consultas. La separación entre resolutor y servidor autoritativo es
deliberada: refleja la arquitectura típica donde el resolutor de una
organización es el punto en el que conviene desplegar la monitorización
#cite(<rfc5452>).

#figure(
  table(
    columns: (auto, auto, auto),
    inset: 6pt,
    [*Nodo*], [*Rol*], [*IP*],
    [`dns_server`], [Autoritativo `example.lab`], [172.20.0.10],
    [`dns_resolver`], [Resolutor recursivo], [172.20.0.20],
    [`attacker`], [Origen del tráfico malicioso], [172.20.0.30],
  ),
  caption: [Direccionamiento del escenario DNS],
) <tab:topo-dns>

El servidor autoritativo (implementado con dnsmasq) define únicamente los
registros `www`, `mail` y `ns` en `example.lab`. Cualquier otro nombre dentro
de esa zona devuelve `NXDOMAIN`, condición que el detector aprovecha. En la
Figura 8 se observa el escenario DNS desplegado correctamente.

#figure(
  image("images/08_dns_docker_ps.png", width: 95%),
  caption: [Contenedores del escenario DNS en ejecución.],
) <fig:dns-ps>

=== Validación previa del servicio

Antes de simular el ataque se valida que tanto la resolución legítima como
la respuesta NXDOMAIN funcionan. La Figura 9 muestra `dig` resolviendo
`www.example.lab` al registro definido (172.20.0.50); la Figura 10 muestra
una consulta a un subdominio inexistente respondiendo `NXDOMAIN`.

#figure(
  image("images/09_dns_dig_legitimo.png", width: 95%),
  caption: [Resolución correcta de un nombre legítimo de `example.lab`.],
) <fig:dig-ok>

#figure(
  image("images/10_dns_dig_nxdomain.png", width: 95%),
  caption: [Respuesta `NXDOMAIN` ante un subdominio inexistente.],
) <fig:dig-nx>

=== Relación con el ataque de Kaminsky

El ataque descrito por Kaminsky en 2008 #cite(<kaminsky2008>) consiste,
esencialmente, en provocar que el resolutor lance consultas iterativas hacia
subdominios aleatorios e inexistentes de un dominio objetivo
(`a1.banco.com`, `xy7.banco.com`, etc.). Por cada consulta, el atacante
intenta adelantarse al servidor autoritativo legítimo respondiendo con
respuestas falsificadas que incluyen un registro `Authority` malicioso. Si
una sola de esas respuestas gana la carrera, se envenena la caché del
resolutor durante el TTL declarado. La firma de este ataque _antes_ de que
se produzca el envenenamiento es, por tanto, un patrón de ráfagas de
consultas a subdominios distintos del mismo dominio padre, con respuestas
mayoritariamente NXDOMAIN. Esa es exactamente la condición que detecta
`alert_dnssnooping`.

El mismo patrón aparece, sin la fase de respuesta falsificada, en lo que se
conoce como _DNS snooping_ o enumeración pasiva: el atacante usa NXDOMAIN
sistemáticos para mapear qué subdominios sí existen y, de paso, qué clientes
han estado preguntando por ellos #cite(<schuba1993dns>).

=== Detector `alert_dnssnooping`

La función monitoriza UDP/53 sobre el resolutor con tres firmas:

+ *Volumen de consultas por origen* (`FIRMA-VOL`): número de queries por IP
  origen en una ventana deslizante de 10 s.
+ *Subdominios únicos por origen* (`FIRMA-ENUM`): conjunto de `qname`
  distintos por IP. Una alta cardinalidad delata enumeración.
+ *NXDOMAIN por cliente* (`FIRMA-NX`): contador de respuestas con `rcode=3`
  enviadas a cada cliente.

La combinación de las dos primeras separa el caso de un cliente legítimo
que repite la misma consulta (no es enumeración) del caso de un atacante
que varía los nombres. La tercera es la firma directa del comportamiento
descrito por Kaminsky. El detector se arranca como muestra la Figura 11.

#figure(
  image("images/11_dns_detector_iniciado.png", width: 95%),
  caption: [Detector `alert_dnssnooping.py` en escucha sobre UDP/53.],
) <fig:dns-det>

=== Gestión de umbrales y falsos positivos

Los umbrales escogidos (`QUERY_TH=15`, `NX_TH=8`, `SUBS_TH=8` en
ventanas de 10 s) son conservadores para un laboratorio. En entornos reales
sería habitual: (i) adaptar la ventana al tráfico medio observado en
_baseline_; (ii) aplicar listas blancas a herramientas conocidas de
_monitoring_; (iii) combinar varias firmas con AND lógico antes de elevar
el nivel de alerta, o exigir persistencia durante varias ventanas seguidas.
Este planteamiento reduce los falsos positivos sin perder sensibilidad ante
el ataque de Kaminsky, donde por su propia naturaleza el atacante necesita
emitir decenas de consultas en pocos segundos.

=== Generador de tráfico en Scapy

El script `dns_attack.py` ejecutado en el contenedor atacante construye, una
a una, peticiones DNS con `qname` aleatorio del dominio `example.lab`. Cada
paquete se envía directamente al resolutor 172.20.0.20 con un puerto de
origen aleatorio. La Figura 12 muestra una porción de la salida de la
herramienta lanzando las consultas.

#figure(
  image("images/12_dns_ataque_ejecutando.png", width: 95%),
  caption: [Generador `dns_attack.py` emitiendo consultas a subdominios aleatorios.],
) <fig:dns-atk>

=== Detección en tiempo real

A los pocos segundos del inicio del ataque las tres firmas DNS se disparan,
tal como se observa en la Figura 13. El detector identifica al atacante por
su IP origen (172.20.0.30) y eleva el alerta indicando el dominio padre
sobre el que se está produciendo la enumeración.

#figure(
  image("images/13_dns_alertas.png", width: 95%),
  caption: [Alertas `FIRMA-VOL`, `FIRMA-ENUM` y `FIRMA-NX` durante el ataque.],
) <fig:dns-alertas>

// ----------------- Resultados -----------------------------------------------
= Resultados

== Parte 1: alertas de envenenamiento ARP

#figure(
  table(
    columns: (auto, auto, auto),
    inset: 6pt,
    align: (left, center, left),
    [*Firma*], [*Disparada*], [*Comentario*],
    [F1: ARP reply no solicitada], [Sí], [Cada paquete _spoofed_],
    [F2: Cambio IP/MAC], [Sí], [10.0.0.2 cambia a MAC del atacante],
    [F3: Ráfaga de replies], [Sí], [> 4 replies / 5 s],
    [F4: Discordancia ETH/ARP], [Ocasional], [Depende del modo de bettercap],
  ),
  caption: [Activación de las firmas ARP durante el ataque],
) <tab:res-arp>

Tras detener el ataque la tabla ARP de la víctima vuelve a su estado
original tras unos minutos, lo que coincide con el TTL de la entrada ARP
del kernel.

== Parte 2: alertas DNS

#figure(
  table(
    columns: (auto, auto, auto),
    inset: 6pt,
    align: (left, center, left),
    [*Firma*], [*Disparada*], [*Comentario*],
    [VOL: $>= 15$ queries / 10 s], [Sí], [Atacante supera el umbral en $approx 2$ s],
    [ENUM: $>= 8$ subdominios únicos / 10 s], [Sí], [Cada query tiene `qname` distinto],
    [NX: $>= 8$ NXDOMAIN / 10 s], [Sí], [Respuestas del autoritativo],
  ),
  caption: [Activación de las firmas DNS durante el ataque simulado],
) <tab:res-dns>

Las consultas legítimas (`dig www.example.lab`) realizadas en paralelo no
disparan ninguna alerta, lo que valida el ajuste de umbrales.

// ----------------- Conclusiones ---------------------------------------------
= Conclusiones

El trabajo confirma que dos clases muy diferentes de ataque —uno de Capa 2
en la propia LAN, otro de Capa 7 contra un resolutor— comparten una misma
característica desde la perspectiva del defensor: ambos dejan patrones de
volumen y de inconsistencia que son detectables con reglas relativamente
simples ejecutadas sobre el tráfico capturado. El uso combinado de Docker
Compose, bettercap, dnsmasq y Scapy ha permitido construir el laboratorio
completo, ejecutar los ataques de forma reproducible y validar las firmas
en cuestión de segundos.

Las firmas implementadas no son, por sí mismas, una defensa: solo detectan.
Una mitigación real requeriría, en el caso ARP, mecanismos como _Dynamic
ARP Inspection_ o entradas estáticas en los nodos críticos; en el caso DNS,
DNSSEC, aleatorización de puerto origen y _0x20 encoding_ como medidas
descritas en #cite(<rfc5452>). No obstante, un IDS basado en firmas como el
aquí descrito sigue siendo la primera capa práctica de detección temprana,
especialmente útil en redes internas donde DNSSEC todavía no se ha
desplegado de extremo a extremo.

#pagebreak()

// ----------------- Bibliografía ---------------------------------------------
#bibliography("bibliography.bib", title: "Bibliografía", style: "ieee")
