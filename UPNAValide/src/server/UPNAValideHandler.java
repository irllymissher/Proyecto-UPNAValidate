package server;
//

import static java.net.HttpURLConnection.HTTP_BAD_REQUEST;
import static java.net.HttpURLConnection.HTTP_NOT_FOUND;
import static java.net.HttpURLConnection.HTTP_OK;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PublicKey;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.xml.crypto.MarshalException;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureException;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.dom.DOMSource;
import javax.xml.validation.Schema;
import javax.xml.validation.Validator;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.SAXException;
import xsigparser.XsignatureParser;
import static java.net.HttpURLConnection.HTTP_NO_CONTENT;
//

final class UPNAValideHandler implements HttpHandler {

    static private final String CLASS_NAME = UPNAValideHandler.class.getName();
    static private final Logger LOGGER = Logger.getLogger(CLASS_NAME);

    static private final int NO_CONTENT = -1;

    // Atributos de objeto:
    // - Índice en RAM del contenido del truststore con claves públicas de docentes
    // - Parser para procesar documentos de firma XML
    // - Esquema para validación de estructura de documentos de firma XML
    private final KeyStore truststore;
    private final DocumentBuilder parser;
    private final Schema schema;

    UPNAValideHandler(final DocumentBuilderFactory parserFactory,
            final Schema schema,
            final KeyStore truststore) throws ParserConfigurationException {
        try {
            this.truststore = truststore;
            // Si la factoría no está preparada para operar con varias
            // hebras de trabajo, habría que emplear un bloque synchronize().
            this.parser = parserFactory.newDocumentBuilder();
            this.schema = schema;
        } catch (final ParserConfigurationException ex) {
            LOGGER.warning("problema en configuración del parser");
            LOGGER.log(Level.SEVERE, "", ex);
            throw ex;
        }
    }

    @Override
    public void handle(final HttpExchange httpExchange) throws IOException {

        final String requestMethodName = httpExchange.getRequestMethod();
        if ("PUT".compareTo(requestMethodName) == 0) {
            handlePutRequest(httpExchange);
        } else {
            httpExchange.sendResponseHeaders(HTTP_BAD_REQUEST, NO_CONTENT);
        }

    }

    private void handlePutRequest(final HttpExchange httpExchange) throws IOException {
        try ( OutputStream body = httpExchange.getResponseBody();  DataOutputStream os = new DataOutputStream(body)) {

            LOGGER.info("recepción de documento XML de firma");

            // 1: recibir el contenido del fichero de firma e instanciar objeto Document
            /**
             * Fuentes: - XSignatureParser.parseXSignatureElement() de
             * XMLParserExamples - Enunciado pagina 9: parse() directo del
             * cuerpo, sin guardar en disco - Enunciado pagina 9: si hay
             * excepcion, 204 sin contenido - synchronized que pide el
             * comentario del constructor de UPNAValideHandler
             */
            final Document document;
            try ( InputStream is = httpExchange.getRequestBody()) {
                synchronized (parser) {
                    document = parser.parse(is);
                }
            } catch (final SAXException ex) {
                LOGGER.info("el formato del documento no es el correcto");
                httpExchange.sendResponseHeaders(HTTP_NO_CONTENT, NO_CONTENT);
                return;
            } catch (final IOException ex) {
                LOGGER.info("problema de I/O al mometno de leer documento");
                httpExchange.sendResponseHeaders(HTTP_NO_CONTENT, NO_CONTENT);
                return;
            }
            // 2: verificar la estructura del documento XML; si el resultado
            //    es negativo, se devuelve respuesta negativa y el proceso finaliza.
            
             // Fuente: SortingHandler.handlePutRequest() de HttpsSortingService (respuesta con HTTP_OK y DataOutputStream)
             if (!validateXMLDocument(document)) {
                httpExchange.sendResponseHeaders(HTTP_OK, 0);
                os.writeBoolean(false);
                return;
            }
            LOGGER.info("validada estructura de documento XML de firma recibido");

            // 3: verificar la firma contenida en els documento XML y devolver respuesta.
            // Fuente: SortingHandler.handlePutRequest() de HttpsSortingService
            final boolean verificationResult = verifySignature(document, truststore);
            LOGGER.log(Level.CONFIG, "Resultado de verificacion de firma: {0}", verificationResult);
            httpExchange.sendResponseHeaders(HTTP_OK, 0);
            os.writeBoolean(verificationResult);

        } catch (final IOException ex) {
            LOGGER.log(Level.WARNING, "error de I/O en comunicación con cliente", ex);
        }

    }

    private boolean validateXMLDocument(final Document document) {

        // Validación del árbol DOM
        
        /**
         * Fuentes:
         *      - XSignatureParser.parseXSignatureElement() de XMLParserExamples 
         *      - DocumentXMLVerifier.java: Validator nuevo en cada llamada 
         *      - Teoria: Anexo 2 (documento valido frente a esquema)
         */
        try {
            final Validator validator = schema.newValidator();
            validator.validate(new DOMSource(document));
        } catch (final SAXException ex) {
            LOGGER.warning("problema en el formato en la estructura del fichero de firma");
            return false;
        } catch (final IOException ex) {
            LOGGER.warning("problema al momento de acceder al documento con la firma");
            return false;
        }
        return true;

    }

    private boolean verifySignature(final Document doc, final KeyStore truststore) {

        final String alias = "__PROVISIONAL_alias";
        final XsignatureParser xsigParser = new XsignatureParser();

        // 1: obtención del elemento <XSIGNATURE>
        // 2: obtención del alias contenido en el elemento <NID>.
        LOGGER.log(Level.INFO, "NID: {0}", alias);

        // 3: consultar si en el truststore existe una entrada con ese alias
        LOGGER.info("NID conocido");

        // 4: recuperar la clave pública asociada a ese alias
        LOGGER.info("recuperada clave pública");

        // 5: extraer el elemento <Signature> y validar con ayuda de la clave pública
        return false;

    }

}
