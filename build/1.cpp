typedef void (*fptr_t)(char*, char*);
struct A { fptr_t handler; };
struct B { struct A a; }; 
struct C { struct A a; };
void copy_with_check(char* dst, char* src) ;
void copy_no_check(char* dst, char* src);
struct C c={{copy_no_check}};
extern char* p1;
extern char* p2;
int main(){

	
	POS1:c.a.handler(p1,p2);
}
