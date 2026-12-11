Az IEC 62351-8 szabvány előírt RBAC (Role-Based Access Control - Jogkör Alapú Hozzáférérsszabályozás) és TLS-titkosított kommunikáció megvalósítása.

Az src mappában található client és server mappák tartalmazzák a futtaható állományokat.
Kliens program --> client/examples/client_example1 --> ./client_exmple1 + a szerver IP címe, például: ./client_example1 10.7.5.51
Szerver program --> server/examples/server_example_access_control  --> ./server_example_access_control

A kliens program mappája tartalmazza a titkosításhoz szükséges kulcsok generálásához a kódokat, valamint a szerverprogram mappájában megtalálható az LDAP lekérdezéshez szükséges kiegészítés.

A kliens és a szerver programot 2 Linux virtuális gépen teszteltem, ott a program az elvártnak megfelelően, a szakdolgoztban leírtak szerint működött.
