#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Language{En,Fr,Es,PtBr}
impl Language{
    pub fn from_tag(value:&str)->Self{
        let primary=value.split(['-','_']).next().unwrap_or("");
        if primary.eq_ignore_ascii_case("fr"){Self::Fr}
        else if primary.eq_ignore_ascii_case("es"){Self::Es}
        else if primary.eq_ignore_ascii_case("pt"){Self::PtBr}else{Self::En}
    }
    pub fn strings(self)->[&'static str;13]{match self{
        Self::En=>["Milvago — review before sending","Destination","Reason","Final text (controls are escaped)","This text was transformed.","Cancel","Approve","Waiting for the service…","Decision received. This does not confirm delivery.","Cancelled.","Unavailable or expired. No new approval was sent.","Decision outcome unconfirmed. Do not retry this approval.","Close"],
        Self::Fr=>["Milvago — vérifier avant l’envoi","Destination","Motif","Texte final (caractères de contrôle échappés)","Ce texte a été transformé.","Annuler","Approuver","En attente du service…","Décision reçue. Cela ne confirme pas la livraison.","Annulé.","Indisponible ou expiré. Aucune nouvelle approbation envoyée.","Résultat de la décision non confirmé. Ne pas réessayer cette approbation.","Fermer"],
        Self::Es=>["Milvago — revisar antes de enviar","Destino","Motivo","Texto final (controles escapados)","Este texto se ha transformado.","Cancelar","Aprobar","Esperando al servicio…","Decisión recibida. Esto no confirma la entrega.","Cancelado.","No disponible o caducado. No se ha enviado otra aprobación.","Resultado de la decisión sin confirmar. No repita esta aprobación.","Cerrar"],
        Self::PtBr=>["Milvago — revisar antes de enviar","Destino","Motivo","Texto final (controles escapados)","Este texto foi transformado.","Cancelar","Aprovar","Aguardando o serviço…","Decisão recebida. Isso não confirma a entrega.","Cancelado.","Indisponível ou expirado. Nenhuma nova aprovação enviada.","Resultado da decisão não confirmado. Não repita esta aprovação.","Fechar"],
    }}
}

/// A reversible literal representation prevents embedded separators, bidi
/// overrides and invisible controls from masquerading as native window labels.
pub fn literal(value:&str)->String{
    use std::fmt::Write;
    let mut output=String::with_capacity(value.len());
    for ch in value.chars(){match ch{
        '\\'=>output.push_str("\\\\"),
        '\n'=>output.push_str("\\n\n"),
        ch if ch.is_control()||matches!(ch,'\u{061c}'|'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')=>{let _=write!(output,"\\u{{{:04X}}}",ch as u32);},
        ch=>output.push(ch),
    }}output
}

#[derive(Debug,Default)]
pub struct Gate{started:bool}
impl Gate{
    pub fn start(&mut self,action:i32,fresh:bool)->Option<bool>{
        if self.started{return None;}self.started=true;
        if !fresh||!matches!(action,0|1){return None;}Some(action==1)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn review_ui_languages_handle_region_case_and_unknown_tags(){
        for (tag,language) in [("fr-CA",Language::Fr),("ES_mx",Language::Es),("pt-PT",Language::PtBr),("PT-br",Language::PtBr),("en-US",Language::En),("",Language::En),("<fr>",Language::En)]{assert_eq!(Language::from_tag(tag),language);}
        for language in [Language::En,Language::Fr,Language::Es,Language::PtBr]{assert!(language.strings().iter().all(|value|!value.is_empty()&&!value.contains('\0')));}
    }
    #[test] fn review_ui_literal_preserves_unicode_and_exposes_controls_without_markup(){
        assert_eq!(literal("<script>é🦜\\\0\t\n\u{202e}\u{2066}"),"<script>é🦜\\\\\\u{0000}\\u{0009}\\n\n\\u{202E}\\u{2066}");
        assert_ne!(literal("\\u{0000}"),literal("\0"));
    }
    #[test] fn review_ui_literal_expansion_is_bounded_for_maximum_input(){
        assert_eq!(literal(&"\0".repeat(256*1024)).len(),256*1024*8);
        assert_eq!(literal(&"🦜".repeat(65536)).len(),256*1024);
    }
    #[test] fn review_ui_decision_can_start_only_once(){
        for action in [0,1]{let mut gate=Gate::default();assert_eq!(gate.start(action,true),Some(action==1));for later in [0,1,2]{assert_eq!(gate.start(later,true),None);}}
    }
    #[test] fn review_ui_expiry_or_invalid_action_latches_the_closed_state(){
        for (action,fresh) in [(1,false),(0,false),(2,true),(-1,true),(i32::MAX,true)]{let mut gate=Gate::default();assert_eq!(gate.start(action,fresh),None);assert_eq!(gate.start(1,true),None);}
    }
}
