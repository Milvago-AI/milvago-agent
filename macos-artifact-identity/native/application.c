#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "identity.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <string.h>
#include <errno.h>

/* Closed roles shared with the retained native observer. A replacement is a
 * staged destination, never a source-reader or a private release namespace. */
int32_t mlv_application_delivery_kind(int32_t location){
    switch(location){
        case 0:return 0;
        case 1:return MLV_APPLICATION_LOCATION_SOURCE;
        case 2:case 5:return MLV_APPLICATION_LOCATION_STAGED;
        case 3:case 4:return MLV_APPLICATION_LOCATION_SOURCE|MLV_APPLICATION_LOCATION_RELEASE;
        default:return -1;
    }
}
const char *mlv_application_delivery_root_name(uint32_t edition,int32_t location){
    if(edition>1||mlv_application_delivery_kind(location)<0)return NULL;
    if(location==2)return edition?".milvago-commercial-application.pending":".milvago-community-application.pending";
    if(location==5)return edition?".milvago-commercial-application.next":".milvago-community-application.next";
    return edition?"Milvago Enterprise.app":"Milvago Community.app";
}

int mlv_application_activation_markers_absent(int parent){
    const char *markers[]={"service-retirement.json","provider-retirement.json",".provider-retirement.pending","release-mutation.json"};
    struct stat metadata;
    for(unsigned i=0;i<sizeof(markers)/sizeof(*markers);i++){
        if(fstatat(parent,markers[i],&metadata,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT)return 0;
    }
    return 1;
}

static const char *names[]={"Contents","MacOS","Resources","PlugIns","Library","SystemExtensions","_CodeSignature","en.lproj","fr.lproj","es.lproj","pt-BR.lproj",
    "Info.plist","milvago-safari-app","embedded.provisionprofile","CodeResources","Localizable.strings","InfoPlist.strings","Localizable.strings","InfoPlist.strings","Localizable.strings","InfoPlist.strings","Localizable.strings","InfoPlist.strings","Milvago Safari.appex",NULL};
static const int parents[]={-1,0,0,0,0,4,0,2,2,2,2,0,1,0,6,7,7,8,8,9,9,10,10,3,5};
_Static_assert(sizeof(names)/sizeof(*names)==25,"closed containing app nodes");
static int directory(unsigned i){return i<11||i>=23;}
static int present(unsigned tree,unsigned i,int signed_tree){return signed_tree||(tree==0?i!=6&&i!=14:tree==1?i!=3&&i!=MLV_SAFARI_SEAL_NODE:i!=3&&i!=16);}
static const char *name(unsigned i,uint32_t edition){return i!=24?names[i]:edition?"ai.milvago.commercial.network-proxy.systemextension":"ai.milvago.community.network-proxy.systemextension";}
static uint64_t limit(unsigned i){return i==11?65536:i==12?67108864:i==13?1048576:i==14?2097152:(i%2?65536:4096);}
static int same_node(const struct stat *a,const struct stat *b){return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_mode==b->st_mode&&a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink&&a->st_size==b->st_size;}
static int inventory(int fd,int parent,uint32_t edition,int signed_tree){
    int copy=fcntl(fd,F_DUPFD_CLOEXEC,0);if(copy<0)return 0;DIR *dir=fdopendir(copy);if(!dir){close(copy);return 0;}
    rewinddir(dir);uint32_t seen=0,wanted=0;int ok=1;
    for(unsigned i=0;i<25;i++)if(present(0,i,signed_tree)&&parents[i]==parent)wanted|=UINT32_C(1)<<i;
    for(;;){errno=0;struct dirent *entry=readdir(dir);if(!entry){if(errno)ok=0;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;int found=-1;
        for(unsigned i=0;i<25;i++)if(present(0,i,signed_tree)&&parents[i]==parent&&!strcmp(entry->d_name,name(i,edition))){found=(int)i;break;}
        if(found<0||(seen&(UINT32_C(1)<<found))){ok=0;break;}seen|=UINT32_C(1)<<found;
    }if(closedir(dir))ok=0;return ok&&seen==wanted;
}
static int own_valid(int root,uint32_t edition,const int fds[25],int signed_tree){
    struct stat top,held,named;if(edition>1||root<0||!fds||fstat(root,&top)||!S_ISDIR(top.st_mode)||top.st_uid!=geteuid()||(top.st_mode&07777)!=0700||!inventory(root,-1,edition,signed_tree))return 0;
    for(unsigned i=0;i<25;i++){
        if(!present(0,i,signed_tree)){if(fds[i]!=-1)return 0;continue;}
        int parent=parents[i]<0?root:fds[parents[i]];
        if(fds[i]<0||parent<0||fstat(fds[i],&held)||fstatat(parent,name(i,edition),&named,AT_SYMLINK_NOFOLLOW)||!same_node(&held,&named)
            ||held.st_dev!=top.st_dev||held.st_uid!=geteuid()||(held.st_mode&07777)!=(directory(i)?0700:0600)
            ||(directory(i)?!S_ISDIR(held.st_mode):(!S_ISREG(held.st_mode)||held.st_nlink!=1||held.st_size<1||(uint64_t)held.st_size>limit(i)))
            ||(i<11&&!inventory(fds[i],(int)i,edition,signed_tree)))return 0;
    }return 1;
}
static int tree_valid(int root,uint32_t edition,const int app[25],const int safari[MLV_SAFARI_NODES],const int provider[17],int signed_tree){
    if(!app||!safari||!provider||!own_valid(root,edition,app,signed_tree)
        ||!(signed_tree?mlv_safari_tree_valid(app[23],safari):mlv_safari_unsigned_tree_valid(app[23],safari))
        ||!(signed_tree?mlv_provider_tree_valid(app[24],provider):mlv_provider_unsigned_tree_valid(app[24],provider)))return 0;
    struct stat nodes[1+MLV_APPLICATION_NODES];if(fstat(root,&nodes[0]))return 0;uint64_t total=0;unsigned index=1;
    for(unsigned tree=0;tree<3;tree++)for(unsigned i=0;i<(tree==0?25:tree==1?MLV_SAFARI_NODES:17);i++){
        if(!present(tree,i,signed_tree))continue;
        int fd=tree==0?app[i]:tree==1?safari[i]:provider[i];struct stat *s=&nodes[index];
        if(fstat(fd,s)||s->st_dev!=nodes[0].st_dev)return 0;
        for(unsigned j=0;j<index;j++)if(nodes[j].st_dev==s->st_dev&&nodes[j].st_ino==s->st_ino)return 0;
        if(S_ISREG(s->st_mode)){if(s->st_size<1||(uint64_t)s->st_size>67108864)return 0;total+=(uint64_t)s->st_size;if(total>134217728)return 0;}index++;
    }return index==1U+MLV_APPLICATION_NODES-(signed_tree?0U:6U);
}
int mlv_application_tree_valid(int root,uint32_t edition,const int app[25],const int safari[MLV_SAFARI_NODES],const int provider[17]){return tree_valid(root,edition,app,safari,provider,1);}
int mlv_application_unsigned_tree_valid(int root,uint32_t edition,const int app[25],const int safari[MLV_SAFARI_NODES],const int provider[17]){return tree_valid(root,edition,app,safari,provider,0);}
static int tree_open(int root,uint32_t edition,int app[25],int safari[MLV_SAFARI_NODES],int provider[17],int signed_tree){
    if(!app||!safari||!provider)return 0;for(unsigned i=0;i<25;i++)app[i]=-1;for(unsigned i=0;i<MLV_SAFARI_NODES;i++)safari[i]=-1;for(unsigned i=0;i<17;i++)provider[i]=-1;
    if(edition>1)return 0;
    for(unsigned i=0;i<25;i++){if(!present(0,i,signed_tree))continue;int parent=parents[i]<0?root:app[parents[i]];if(parent<0)return 0;
        app[i]=openat(parent,name(i,edition),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|(directory(i)?O_DIRECTORY:0));if(app[i]<0)return 0;
    }
    // Child root descriptors belong only to app[] and remain borrowed here.
    if(!(signed_tree?mlv_safari_tree_open(app[23],safari):mlv_safari_unsigned_tree_open(app[23],safari))
        ||!(signed_tree?mlv_provider_tree_open(app[24],provider):mlv_provider_unsigned_tree_open(app[24],provider)))return 0;
    return tree_valid(root,edition,app,safari,provider,signed_tree);
}
int mlv_application_tree_open(int root,uint32_t edition,int app[25],int safari[MLV_SAFARI_NODES],int provider[17]){return tree_open(root,edition,app,safari,provider,1);}
int mlv_application_unsigned_tree_open(int root,uint32_t edition,int app[25],int safari[MLV_SAFARI_NODES],int provider[17]){return tree_open(root,edition,app,safari,provider,0);}
int mlv_application_tree_close(int app[25],int safari[MLV_SAFARI_NODES],int provider[17]){
    if(!app||!safari||!provider)return 0;int ok=mlv_safari_tree_close(safari);if(!mlv_provider_tree_close(provider))ok=0;
    for(int i=24;i>=0;i--){int fd=app[i];app[i]=-1;if(fd>=0&&close(fd))ok=0;}return ok;
}
size_t mlv_application_expected_size(void){return sizeof(mlv_application_expected);}
size_t mlv_application_safari_offset(void){return offsetof(mlv_application_expected,safari);}
size_t mlv_application_provider_offset(void){return offsetof(mlv_application_expected,provider);}
size_t mlv_application_unsigned_size(void){return sizeof(mlv_application_unsigned);}
size_t mlv_application_unsigned_safari_offset(void){return offsetof(mlv_application_unsigned,safari);}
size_t mlv_application_unsigned_provider_offset(void){return offsetof(mlv_application_unsigned,provider);}

/* These operational trees have their own Root/permission predicates. The
 * factory's non-Root, private immutable capture checks above remain separate. */
int mlv_application_delivery_node(uint32_t edition,uint32_t index,int32_t *p,const char **n,uint64_t *maximum){
    if(edition>1||index>=MLV_DELIVERY_NODES||!p||!n||!maximum)return 0;
    /* The stapled ticket is distinct from the signed resource envelope. Its
     * retained bytes are transported, never treated as notarization approval. */
    if(index==MLV_DELIVERY_NODES-1){*p=0;*n="CodeResources";*maximum=2097152;return 1;}
    if(index<25){*p=parents[index];*n=name(index,edition);*maximum=directory(index)?0:limit(index);return 1;}
    int32_t child;
    if(index<MLV_PROVIDER_NODE){if(!mlv_safari_layout_node(index-25,&child,n,maximum))return 0;*p=child<0?23:25+child;}
    else{if(!mlv_provider_layout_node(index-MLV_PROVIDER_NODE,&child,n,maximum))return 0;*p=child<0?24:MLV_PROVIDER_NODE+child;}
    return 1;
}
static int delivery_inventory(int fd,int parent,uint32_t edition){
    int copy=fcntl(fd,F_DUPFD_CLOEXEC,0);if(copy<0)return 0;
    DIR *dir=fdopendir(copy);if(!dir){close(copy);return 0;}rewinddir(dir);
    uint8_t seen[MLV_DELIVERY_NODES]={0};int ok=1;
    for(;;){errno=0;struct dirent *entry=readdir(dir);if(!entry){if(errno)ok=0;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        int found=-1;for(unsigned i=0;i<MLV_DELIVERY_NODES;i++){int32_t p;const char *n;uint64_t maximum;
            if(!mlv_application_delivery_node(edition,i,&p,&n,&maximum)){ok=0;break;}
            if(p==parent&&!strcmp(entry->d_name,n)){found=(int)i;break;}
        }
        if(found<0||seen[found]){ok=0;break;}seen[found]=1;
    }
    for(unsigned i=0;i<MLV_DELIVERY_NODES&&ok;i++){int32_t p;const char *n;uint64_t maximum;
        if(!mlv_application_delivery_node(edition,i,&p,&n,&maximum)||seen[i]!=(p==parent))ok=0;
    }
    if(closedir(dir))ok=0;return ok;
}
static int delivery_flags(const struct stat *s,int top,int installed){
#if defined(__APPLE__)
    return s->st_flags==(top&&installed==1?UF_IMMUTABLE:0);
#else
    (void)s;(void)top;(void)installed;return 1;
#endif
}
static int delivery_valid(int root,uint32_t edition,const int fds[MLV_DELIVERY_NODES],int installed,uid_t owner,gid_t group){
    struct stat nodes[1+MLV_DELIVERY_NODES],named;
    if(!fds||root<0||edition>1||installed<0||installed>3||fstat(root,&nodes[0])||!S_ISDIR(nodes[0].st_mode)
        ||nodes[0].st_uid!=owner||nodes[0].st_gid!=group||(nodes[0].st_mode&07777)!=((installed==1||installed==3)?0755:0700)
        ||!delivery_flags(&nodes[0],1,installed)||!delivery_inventory(root,-1,edition))return 0;
    uint64_t total=0,safari_resources=0;unsigned files=0;
    for(unsigned i=0;i<MLV_DELIVERY_NODES;i++){
        int32_t p;const char *n;uint64_t maximum;
        if(!mlv_application_delivery_node(edition,i,&p,&n,&maximum))return 0;
        int parent=p<0?root:fds[p];struct stat *s=&nodes[i+1];
        unsigned mode=installed?(!maximum||i==12||i==30||i==MLV_PROVIDER_NODE+9?0755:0644):(maximum?0600:0700);
        if(fds[i]<0||parent<0||fstat(fds[i],s)||fstatat(parent,n,&named,AT_SYMLINK_NOFOLLOW)||!same_node(s,&named)
            ||s->st_dev!=nodes[0].st_dev||s->st_uid!=owner||s->st_gid!=group||(s->st_mode&07777)!=mode||!delivery_flags(s,0,installed)
            ||(maximum?(!S_ISREG(s->st_mode)||s->st_nlink!=1||s->st_size<1||(uint64_t)s->st_size>maximum):(!S_ISDIR(s->st_mode)||!delivery_inventory(fds[i],(int)i,edition))))return 0;
        for(unsigned j=0;j<=i;j++)if(nodes[j].st_dev==s->st_dev&&nodes[j].st_ino==s->st_ino)return 0;
        if(maximum){total+=(uint64_t)s->st_size;files++;if(total>134217728)return 0;
            if(i>=31&&i<31+MLV_SAFARI_RESOURCES){safari_resources+=(uint64_t)s->st_size;if(safari_resources>16777216)return 0;}}
    }
    return files==MLV_DELIVERY_FILES;
}
static int delivery_open(int root,uint32_t edition,int fds[MLV_DELIVERY_NODES],int installed,uid_t owner,gid_t group){
    if(!fds)return 0;for(unsigned i=0;i<MLV_DELIVERY_NODES;i++)fds[i]=-1;
    if(edition>1)return 0;
    for(unsigned i=0;i<MLV_DELIVERY_NODES;i++){int32_t p;const char *n;uint64_t maximum;
        if(!mlv_application_delivery_node(edition,i,&p,&n,&maximum))return 0;
        int parent=p<0?root:fds[p];if(parent<0)return 0;
        fds[i]=openat(parent,n,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|(maximum?0:O_DIRECTORY));if(fds[i]<0)return 0;
    }
    return delivery_valid(root,edition,fds,installed,owner,group);
}
int mlv_application_source_tree_open(int root,uint32_t edition,int fds[MLV_DELIVERY_NODES]){return delivery_open(root,edition,fds,0,0,0);}
int mlv_application_source_tree_valid(int root,uint32_t edition,const int fds[MLV_DELIVERY_NODES]){return delivery_valid(root,edition,fds,0,0,0);}
int mlv_application_installed_tree_open(int root,uint32_t edition,int fds[MLV_DELIVERY_NODES]){return delivery_open(root,edition,fds,1,0,0);}
int mlv_application_installed_tree_valid(int root,uint32_t edition,const int fds[MLV_DELIVERY_NODES]){return delivery_valid(root,edition,fds,1,0,0);}
int mlv_application_moving_tree_valid(int root,uint32_t edition,const int fds[MLV_DELIVERY_NODES]){return delivery_valid(root,edition,fds,3,0,0);}
/* Private publication stage: public descendant permissions beneath a700 root,
 * with no immutable flag until its final exclusive name is established. */
int mlv_application_staged_tree_open(int root,uint32_t edition,int fds[MLV_DELIVERY_NODES]){return delivery_open(root,edition,fds,2,0,0);}
int mlv_application_staged_tree_valid(int root,uint32_t edition,const int fds[MLV_DELIVERY_NODES]){return delivery_valid(root,edition,fds,2,0,0);}
int mlv_application_delivery_tree_close(int fds[MLV_DELIVERY_NODES]){
    if(!fds)return 0;int ok=1;for(int i=MLV_DELIVERY_NODES-1;i>=0;i--){int fd=fds[i];fds[i]=-1;if(fd>=0&&close(fd))ok=0;}return ok;
}
size_t mlv_installed_application_expected_size(void){return sizeof(mlv_installed_application_expected);}
static int delivery_nonzero(const uint8_t *bytes,size_t size){uint8_t bits=0;for(size_t i=0;i<size;i++)bits|=bytes[i];return bits!=0;}
static int delivery_text(const char *bytes,size_t size,const char *value){
    size_t n=strlen(value);if(n>=size||memcmp(bytes,value,n))return 0;
    for(size_t i=n;i<size;i++)if(bytes[i])return 0;return 1;
}
static int delivery_release(const char bytes[24]){
    size_t length=strnlen(bytes,24);if(length<5||length==24)return 0;
    for(size_t i=length;i<24;i++)if(bytes[i])return 0;
    unsigned parts=0;size_t at=0;
    while(at<length){unsigned value=0,count=0;char first=bytes[at];
        while(at<length&&bytes[at]>='0'&&bytes[at]<='9'){value=value*10U+(unsigned)(bytes[at++]-'0');if(++count>5||value>65535)return 0;}
        if(!count||(count>1&&first=='0')||++parts>3)return 0;
        if(at==length)break;if(bytes[at++]!='.'||at==length)return 0;
    }
    return parts==3;
}
int mlv_installed_application_expected_valid(const mlv_installed_application_expected *e){
    if(!e)return 0;const mlv_identity_expected *a=&e->roles[0];
    const char *binaries[]={"milvago-safari-app","milvago-safari-extension","milvago-network-proxy"};
    const unsigned profiles[]={6,5,4};uint64_t total=0;
    if(a->edition>1||a->count!=1||(a->cpus[0]!=0x0100000cU&&a->cpus[0]!=0x01000007U)||a->cpus[1]||a->team[10]||!delivery_release(a->release)||a->source[64])return 0;
    for(unsigned i=0;i<10;i++)if(!((a->team[i]>='A'&&a->team[i]<='Z')||(a->team[i]>='0'&&a->team[i]<='9')))return 0;
    int source_nonzero=0;for(unsigned i=0;i<64;i++){char c=a->source[i];if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return 0;source_nonzero|=c!='0';}if(!source_nonzero)return 0;
    if(!delivery_nonzero(e->agent_pins[0],20)||!delivery_nonzero(e->agent_pins[1],20)||memcmp(e->agent_pins[0],e->agent_pins[1],20)>=0)return 0;
    if(!delivery_nonzero(e->selected_agent,20)||(memcmp(e->selected_agent,e->agent_pins[0],20)&&memcmp(e->selected_agent,e->agent_pins[1],20)))return 0;
    for(unsigned i=0;i<3;i++){const mlv_identity_expected *r=&e->roles[i];
        if(r->edition!=a->edition||r->count!=1||memcmp(r->cpus,a->cpus,sizeof(a->cpus))||r->profile!=profiles[i]
            ||memcmp(r->team,a->team,sizeof(a->team))||memcmp(r->release,a->release,sizeof(a->release))||memcmp(r->source,a->source,sizeof(a->source))
            ||!delivery_text(r->binary,sizeof(r->binary),binaries[i])||r->bytes<33||r->bytes>67108864||!delivery_nonzero(r->sha256,32)||!delivery_nonzero(e->cdhashes[i],20))return 0;
        for(unsigned j=0;j<2;j++)if(!memcmp(e->agent_pins[j],e->cdhashes[i],20))return 0;
        for(unsigned j=0;j<i;j++)if(!memcmp(e->cdhashes[j],e->cdhashes[i],20))return 0;
        total+=r->bytes;
    }
    return total<=134217728;
}
#if !defined(__APPLE__)
/* Portable ownership fixture only; production entry points above always
 * require Root. This does not simulate APFS, native seals or immutability. */
int mlv_application_delivery_fixture_open(int root,uint32_t edition,int fds[MLV_DELIVERY_NODES],uint32_t installed){return installed<3?delivery_open(root,edition,fds,(int)installed,geteuid(),getegid()):0;}
int mlv_application_delivery_fixture_valid(int root,uint32_t edition,const int fds[MLV_DELIVERY_NODES],uint32_t installed){return installed<3?delivery_valid(root,edition,fds,(int)installed,geteuid(),getegid()):0;}
#endif

static int nonzero(const uint8_t *data){uint8_t bits=0;for(unsigned i=0;i<32;i++)bits|=data[i];return bits!=0;}
static uint64_t part_limit(unsigned i){return i==0||i==MLV_PROVIDER_PAYLOAD?65536:i==1||i==12||i==MLV_PROVIDER_PAYLOAD+1?67108864:i==2||i==MLV_PROVIDER_PAYLOAD+7?1048576:i<11?(i%2?65536:4096):i==11?16384:i<MLV_PROVIDER_PAYLOAD?2097152:i==MLV_PROVIDER_PAYLOAD+2?8192:4096;}
int mlv_application_build_captures(const mlv_application_unsigned *before,const mlv_application_expected *after,mlv_identity_build_input captures[2][MLV_APPLICATION_PAYLOADS]){
    if(!before||!after||!captures)return 0;memset(captures,0,2*MLV_APPLICATION_PAYLOADS*sizeof(**captures));
    const mlv_identity_expected *a=&after->application,*roles[]={a,&after->safari.safari,&after->provider.provider};
    if(a->profile!=6||after->safari.safari.profile!=5||after->provider.provider.profile!=4||a->edition>1||a->count!=1
        ||(a->cpus[0]!=0x0100000cU&&a->cpus[0]!=0x01000007U))return 0;
    for(unsigned i=1;i<3;i++)if(roles[i]->count!=1||roles[i]->edition!=a->edition||memcmp(roles[i]->cpus,a->cpus,sizeof(a->cpus))
        ||memcmp(roles[i]->team,a->team,sizeof(a->team))||memcmp(roles[i]->release,a->release,sizeof(a->release))||memcmp(roles[i]->source,a->source,sizeof(a->source)))return 0;
    captures[0][0]=before->info;captures[0][1]=before->executable;captures[0][2]=before->profile;
    captures[1][0]=after->info;captures[1][2]=after->profile;
    for(unsigned i=0;i<8;i++){captures[0][3+i]=before->locales[i];captures[1][3+i]=after->locales[i];}
    captures[0][11]=before->safari.info;captures[0][12]=before->safari.executable;captures[1][11]=after->safari.info;
    for(unsigned i=0;i<MLV_SAFARI_RESOURCES;i++){captures[0][13+i]=before->safari.resources[i];captures[1][13+i]=after->safari.resources[i];}
    captures[0][MLV_PROVIDER_PAYLOAD]=before->provider.info;captures[0][MLV_PROVIDER_PAYLOAD+1]=before->provider.executable;captures[0][MLV_PROVIDER_PAYLOAD+2]=before->provider.pins;captures[0][MLV_PROVIDER_PAYLOAD+7]=before->provider.profile;
    captures[1][MLV_PROVIDER_PAYLOAD]=after->provider.info;captures[1][MLV_PROVIDER_PAYLOAD+2]=after->provider.pins;captures[1][MLV_PROVIDER_PAYLOAD+7]=after->provider.profile;
    for(unsigned i=0;i<4;i++){captures[0][MLV_PROVIDER_PAYLOAD+3+i]=before->provider.locales[i];captures[1][MLV_PROVIDER_PAYLOAD+3+i]=after->provider.locales[i];}
    const unsigned executables[]={1,12,MLV_PROVIDER_PAYLOAD+1};
    for(unsigned i=0;i<3;i++){unsigned j=executables[i];captures[1][j].bytes=roles[i]->bytes;memcpy(captures[1][j].sha256,roles[i]->sha256,32);
        if(captures[0][j].bytes<64||captures[0][j].bytes>=captures[1][j].bytes)return 0;
    }
    uint64_t totals[2]={0,0},resources[2]={0,0};
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<MLV_APPLICATION_PAYLOADS;i++){
        if(!captures[tree][i].bytes||captures[tree][i].bytes>part_limit(i)||!nonzero(captures[tree][i].sha256))return 0;
        totals[tree]+=captures[tree][i].bytes;if(i>=13&&i<MLV_PROVIDER_PAYLOAD)resources[tree]+=captures[tree][i].bytes;
        if(i!=1&&i!=12&&i!=MLV_PROVIDER_PAYLOAD+1&&(captures[0][i].bytes!=captures[1][i].bytes||memcmp(captures[0][i].sha256,captures[1][i].sha256,32)))return 0;
    }
    const mlv_identity_build_input *seals[]={&after->seal,&after->safari.seal,&after->provider.seal};
    for(unsigned i=0;i<3;i++){if(!seals[i]->bytes||seals[i]->bytes>2097152||!nonzero(seals[i]->sha256))return 0;totals[1]+=seals[i]->bytes;}
    return totals[0]<=134217728&&totals[1]<=134217728&&resources[0]<=16777216&&resources[1]<=16777216;
}
static int read_part(int fd,uint8_t *out,size_t size,uint64_t offset){
    while(size){ssize_t n=pread(fd,out,size,(off_t)offset);if(n<0&&errno==EINTR)continue;if(n<=0)return 0;out+=n;size-=(size_t)n;offset+=(uint64_t)n;}return 1;
}
/* Byte comparison only. Hashing immutable captures and all three actual
 * signatures are separate mandatory steps in the native observer. */
int mlv_application_bundle_delta(const int input[MLV_APPLICATION_PAYLOADS],const int output[MLV_APPLICATION_PAYLOADS],const mlv_application_unsigned *before,const mlv_application_expected *after){
    mlv_identity_build_input captures[2][MLV_APPLICATION_PAYLOADS];if(!input||!output||!mlv_application_build_captures(before,after,captures))return 0;
    struct stat identities[2*MLV_APPLICATION_PAYLOADS];
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<MLV_APPLICATION_PAYLOADS;i++){
        unsigned index=tree*MLV_APPLICATION_PAYLOADS+i;int fd=tree?output[i]:input[i];
        if(fd<0||fstat(fd,&identities[index])||!S_ISREG(identities[index].st_mode)||(uint64_t)identities[index].st_size!=captures[tree][i].bytes)return 0;
        for(unsigned j=0;j<index;j++)if(identities[index].st_dev==identities[j].st_dev&&identities[index].st_ino==identities[j].st_ino)return 0;
    }
    uint8_t a[16384],b[16384];
    for(unsigned i=0;i<11;i++)if(i!=1)for(uint64_t at=0;at<captures[0][i].bytes;){
        size_t n=(size_t)(captures[0][i].bytes-at);if(n>sizeof(a))n=sizeof(a);
        if(!read_part(input[i],a,n,at)||!read_part(output[i],b,n,at)||memcmp(a,b,n))return 0;at+=n;
    }
    return mlv_identity_signing_delta(input[1],output[1],after->application.cpus[0],before->executable.bytes,after->application.bytes)
        &&mlv_safari_bundle_delta(&input[11],&output[11],&before->safari,&after->safari)
        &&mlv_provider_bundle_delta(&input[MLV_PROVIDER_PAYLOAD],&output[MLV_PROVIDER_PAYLOAD],&before->provider,&after->provider);
}
