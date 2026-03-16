#include<iostream>
#define offset(type,member)(\
    (size_t) &(((type*)0)->member)\
)

#define container_of(type,member,ptr)({\
    typeof(((type*)0)->member) *_ptr=ptr;\
    const size_t offs=(size_t) &(((type*)0)->member);\
    (type*)(((char*)_ptr-offs));\
})

struct Inner{
    int a;
    int b;
};

struct OuterV{
    int a;
    Inner inner;
};


int main(){
    OuterV O={1,{2,3}};
    Inner* I=&(O.inner);
    OuterV* o2=container_of(OuterV,inner,I);
    std::cout<<(o2->inner.b)<<std::endl;

}