package server;

/**
 *
 * @author MAZ
 */
import static java.util.concurrent.TimeUnit.MILLISECONDS;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.validation.Schema;
//

public final class UPNAValideServer {

    static private final String CLASS_NAME = UPNAValideServer.class.getName();
    static private final Logger LOGGER = Logger.getLogger(CLASS_NAME);

    static private final String ENDPOINT = "/valide";

    // Singleton: solo se va a instanciar un objeto de clase UPNAValideServer
    static private UPNAValideServer SERVER = null;

    // Servidor HTTPS: una vez arrancado, queda a la escucha hasta su detención.
    private final HttpsServer httpsServer;

    ////////////////////////////////////
    // Método que arranca el servicio //
    ////////////////////////////////////
    static public void start(final int port,
            final int nthreads,
            final Schema schema,
            final KeyStore keystore) throws Exception {

        if (SERVER != null) {
            return;
        }

        // Instanciación de singleton
        synchronized (UPNAValideServer.class) {
            if (SERVER == null) {
                SERVER = new UPNAValideServer(port, nthreads, schema, keystore);
            }
        }

    }

    // Constructor privado
    private UPNAValideServer(final int port,
            final int nthreads,
            final Schema schema,
            final KeyStore keystore) throws Exception {

        final DocumentBuilderFactory parserFactory;
        final UPNAValideHandler handler;

        // 1: obtención de la factoría de parsers de ficheros de firma XML; hay
        //    que usar el método privado getParserFactory() definido más abajo.
        
        // Fuente: mismo try/catch que el constructor de UPNAValideHandler   
        try {
            parserFactory = getParserFactory();
        } catch (final ParserConfigurationException e) {
            LOGGER.warning("error en la configuracion para la factoria de los parsers");
            LOGGER.log(Level.SEVERE, "", e);
            throw e;
        }

        // 2: instanciación del manejador de peticiones:
        // - Factoría para instanciar un parser con el que procesar el fichero de firma
        // - Esquema para validar la estructura del documento de firma recibido
        // - Keystore donde buscar la clave pública del autor/a del documento
        
        /**
         * Fuentes:
         *      - Teoria: Anexo 1 (new HttpVerificationHandler(keyStore, xsigSchema))
         *      - Constructor de UPNAValideHandler
         */
        try {
            handler = new UPNAValideHandler(parserFactory, schema, keystore);
        } catch (final ParserConfigurationException e) {
            LOGGER.warning("error eal instanciar el manejador de las petciones");
            LOGGER.log(Level.SEVERE, "", e);
            throw e;
        }

        // 3: configuración del servidor HTTPS
        
        /**
         * Fuentes:
         *      - sorting.service.txt y HttpsSortingService
         *      - enunciado paginas 8 y 10
         *      - javadoc de InetSocketAddress(int port)
         */
        try {
            final InetSocketAddress hostAddress = new InetSocketAddress(port);
            this.httpsServer = HttpsServer.create(hostAddress, 0);

            final ExecutorService executor = Executors.newFixedThreadPool(nthreads);
            httpsServer.setExecutor(executor);
            httpsServer.createContext(ENDPOINT, handler);

            final SSLContext sslContext = SSLContext.getDefault();
            httpsServer.setHttpsConfigurator(new HttpsConfigurator(sslContext) {
                @Override
                public void configure(final HttpsParameters params) {
                    final SSLContext sslContext = getSSLContext();
                    final SSLEngine sslEngine = sslContext.createSSLEngine();
                    final SSLParameters sslParameters = sslContext.getSupportedSSLParameters();

                    params.setNeedClientAuth(false);
                    params.setCipherSuites(sslEngine.getEnabledCipherSuites());
                    params.setProtocols(sslEngine.getEnabledProtocols());
                    params.setSSLParameters(sslParameters);
                }
            });
            httpsServer.start();
            LOGGER.log(Level.INFO, "servidor HTTPS activo por puerto {0}", Integer.toString(port));
        } catch (final BindException ex) {
            LOGGER.warning("la direccion esta en uSo");
            throw ex;
        } catch (final NoSuchAlgorithmException ex) {
            LOGGER.warning("implementación de protocolo TLS/SSL no encontrada");
            throw ex;
        }
    }

    ////////////////////////////////////
    // Método que detiene el servicio //
    ////////////////////////////////////
    static public void stop() {
        if (SERVER == null) {
            return;
        }
        SERVER.httpsServer.stop(0);
        final ExecutorService executor = (ExecutorService) SERVER.httpsServer.getExecutor();
        executor.shutdown();
        // Bucle que espera hasta terminar todas las tareas en curso y encoladas.
        // Evita que el proceso del lanzador del servicio finalice antes de que
        // se hayan atendido todas las tareas aceptadas.
        boolean isTerminated;
        do {
            try {
                // Consulta cada segundo si todavía quedan tareas activas.
                isTerminated = executor.awaitTermination(1000, MILLISECONDS);
            } catch (final InterruptedException ex) {
                LOGGER.log(Level.SEVERE, "{0}", ex);
                return;
            }
        } while (!isTerminated);
        SERVER = null;
        LOGGER.info("tareas pendientes completadas");
        LOGGER.info("servicio detenido");
    }

    private DocumentBuilderFactory getParserFactory()
            throws ParserConfigurationException {
        // Se instancia la factoría de parsers.
        final DocumentBuilderFactory parserFactory = DocumentBuilderFactory.newInstance();
        // Se configura la factoría de parsers.
        parserFactory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        parserFactory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        // Es fundamental que el parser del documento
        // de firma XML pueda tratar espacios de nombres.
        parserFactory.setNamespaceAware(true);
        parserFactory.setIgnoringElementContentWhitespace(true);
        parserFactory.setExpandEntityReferences(false);
        return parserFactory;
    }

}
