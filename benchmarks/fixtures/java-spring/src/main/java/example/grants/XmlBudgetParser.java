// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
package example.grants;

import java.io.InputStream;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;

public class XmlBudgetParser {
    public Document parse(InputStream donorBudgetXml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        return db.parse(donorBudgetXml);
    }
}
